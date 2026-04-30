<?php
namespace LibreNMS\OS;

use App\Models\Device;
use App\Models\EntPhysical;
use App\Models\Eventlog;

use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Log;
 use Illuminate\Support\Facades\Cache;

use LibreNMS\OS;
use LibreNMS\Interfaces\Polling\OSPolling;
use LibreNMS\Interfaces\Data\DataStorageInterface;

use LibreNMS\Enum\Severity;

use SnmpQuery;

class NeocomWatch extends OS implements OSPolling
{
    /* -----------------------------------------------------------------
     * ENTITY DISCOVERY
     * Note: We only care about Repeater and Enterprise types. The rest are just noise.
     * Enterprise is renamed as Agent, and Repeater's Name/Alias are swapped to better reflect their meaning.
     * in ENTITY-MIB, Repeater's PhysicalName is actually the Radio ID, and PhysicalAlias is the human-friendly name.
     * For Agent (Enterprise), we keep Name as Name and Alias as Alias so they differ from Repeaters.
     * ----------------------------------------------------------------- */
    public function discoverEntityPhysical(): Collection
    {
        \d_echo(">>> NeocomWatch discoverEntityPhysical EXECUTED <<<\n");

        $inventory = new Collection();

        $physicalData = SnmpQuery::walk([
            'ENTITY-MIB::entPhysicalDescr',         // Enterprise/Mnis/Repeater
            'ENTITY-MIB::entPhysicalContainedIn',   // Index of parent (0 if top-level)
            'ENTITY-MIB::entPhysicalClass',         // right now always other (1)
            'ENTITY-MIB::entPhysicalParentRelPos',  // 1/2/-1
            'ENTITY-MIB::entPhysicalName',          // XXXXX <-Radio id
            'ENTITY-MIB::entPhysicalAlias',         // Human-friendly name
            'ENTITY-MIB::entPhysicalAssetID',       // IPaddress:port
        ])->table(1);

        foreach ($physicalData as $index => $row) {
            
            $rawDescr =         (string) ($row['ENTITY-MIB::entPhysicalDescr'] ?? '');
            $containedIn =         (int) ($row['ENTITY-MIB::entPhysicalContainedIn'] ?? 0);
            $class =               (int) ($row['ENTITY-MIB::entPhysicalClass'] ?? 1);
            $PRP =                 (int) ($row['ENTITY-MIB::entPhysicalParentRelPos'] ?? 0);
            $rawName     = trim((string) ($row['ENTITY-MIB::entPhysicalName'] ?? ''), '" ');
            $rawAlias    = trim((string) ($row['ENTITY-MIB::entPhysicalAlias'] ?? ''), '" ');
            $rawAssetID  = trim((string) ($row['ENTITY-MIB::entPhysicalAssetID'] ?? ''), '" ');

            $contains = fn(string $needle): bool =>
                stripos($rawDescr, $needle) !== false;

            $isRepeater   = $contains('Repeater');
            $isEnterprise = $contains('Enterprise');
            $isMnis       = $contains('Mnis');

            $isFRU = $isRepeater;


            switch (true) {
                case $isRepeater:
                    // Repeater: swap name/alias semantics
                    $type  = 'Repeater';
                    $name  = 'Repeater ' . ($rawAlias ?: $index);
                    $alias = 'Radio Id: ' . ($rawName ?: $index);
                    break;

                case $isEnterprise:
                    // Agent: standard semantics
                    $type  = 'TRBOnet Agent';
                    $name = 'Agent Id: ' . ($rawName ?: $index);
                    $alias = $rawAlias;
                    break;
                
                case $isMnis:
                    // Mnis: standard semantics
                    $type  = 'Mnis';
                    $name  = 'Mnis Id: ' . ($rawName ?: $index);
                    $alias = $rawAlias;
                    break;

                default:
                    // Ignore everything else, goes back to next row in foreach
                    continue 2;
            }

            $inventory->push(new EntPhysical([
                'entPhysicalIndex'       => $index,
                'entPhysicalDescr'       => $type,                 // your logic
                'entPhysicalClass'       => $class,
                'entPhysicalName'        => $name,                 // your naming
                'entPhysicalAlias'       => $alias,                // your naming
                'entPhysicalAssetID'     => $rawAssetID ?: null,
                'entPhysicalContainedIn' => $containedIn,
                'entPhysicalIsFRU'       => $isFRU,
                'oid'                    => ".1.3.6.1.2.1.47.1.1.1.1.2.$index",
            ]));
     
        }

        return $inventory;
    }

    /* -----------------------------------------------------------------
    * POLLER – EVENTLOG‑ONLY ALARMS
    * Note: Only Repeater has sensors and thus alarms. Enterprise/Agents are just containers.
    * ----------------------------------------------------------------- */
    public function pollOS(DataStorageInterface $datastore): void
    {
        $device = $this->getDevice();

        \d_echo(">>> NeocomWatch pollOS EXECUTED <<<\n");
           
        $repeaters = EntPhysical::where('device_id', $device->device_id)
            ->where('entPhysicalDescr', 'Repeater')
            ->get()
            ->keyBy('entPhysicalIndex');

        if ($repeaters->isEmpty()) {
            return;
        }

        // Version-scoped alarm dictionary (vendor + LibreNMS severity)
        $lookup = $this->getAlarmLookup();
        if (empty($lookup)) {
            return;
        }

        // Fetch current alarm bitmaps for all entities
        $alarmLists = SnmpQuery::walk([
            'CISCO-ENTITY-ALARM-MIB::ceAlarmList',
        ])->table(1);

        foreach ($alarmLists as $entIndex => $row) {

            // Only process Repeaters
            if (!isset($repeaters[$entIndex])) {
                continue;
            }

            $repeater = $repeaters[$entIndex];

            $currentAlarmCodes = $this->decodeAlarmBits(
                $row['CISCO-ENTITY-ALARM-MIB::ceAlarmList'] ?? ''
            );

            // Load previous alarm state for this repeater
            $stateKey = "repeater_prev_alarm_codes_$entIndex";
            $previousAlarmCodes = $this->loadState($device, $stateKey);

            // ---- New alarms ----
            foreach ($currentAlarmCodes as $alarmCode => $_) {
                if (isset($previousAlarmCodes[$alarmCode])) {
                    continue;
                }

                $info = $lookup[$alarmCode]
                    ?? ['severity' => Severity::Warning, 'text' => "Unknown Alarm $alarmCode"];

                $msg = "[{$repeater->entPhysicalName}] {$info['text']}";
                Eventlog::log(
                    $msg,
                    $device,
                    'device',
                    $info['severity'],   // ✅ already normalized
                    $entIndex
                );
            }

            // ---- Cleared alarms ----
            foreach ($previousAlarmCodes as $alarmCode => $_) {
                if (isset($currentAlarmCodes[$alarmCode])) {
                    continue;
                }

                $info = $lookup[$alarmCode]
                    ?? ['text' => "Unknown Alarm $alarmCode"];

                $msg = "[{$repeater->entPhysicalName}] CLEAR: {$info['text']}";
                Eventlog::log(
                    $msg,
                    $device,
                    'device',
                    Severity::Ok,
                    $entIndex
                );
            }

            // Persist current alarm state
            $this->saveState($device, $stateKey, $currentAlarmCodes);
        }
    }

    /* -----------------------------------------------------------------
     * HELPERS
     * ----------------------------------------------------------------- */


    
    /**
     * Build and return the alarm lookup table for the current Watch software version.
     *
     * This method returns a version-scoped, cached dictionary of alarm metadata
     * derived from CISCO-ENTITY-ALARM-MIB (ceAlarmDescrTable).
     *
     * The table is built once per Watch OS/firmware version, normalized to
     * LibreNMS severities, cached with TTL, and reused across poll cycles.
     *
     * The returned lookup is READ-ONLY for callers.
     *
     * HOW TO USE:
     *   $lookup = $this->getAlarmLookup();
     *   $info   = $lookup[$alarmCode];
     *
     *   $info['text']             // string: vendor alarm description
     *   $info['vendor_severity']  // int: vendor (Cisco/Motorola) severity
     *   $info['severity']         // Severity enum: LibreNMS-normalized severity
     *
     * @return array<int, array{
     *     vendor_severity:int,
     *     severity:\LibreNMS\Enum\Severity,
     *     text:string
     * }>
     */
    private function getAlarmLookup(): array
    {
        $device = $this->getDevice();

        // Version-scoped key (shared across watches of the same version)
        $cacheKey = 'neocom_watch_alarm_lookup:' . md5(
            $device->os . '|' . $device->hardware
        );

        // 1. Try cache
        $lookup = Cache::get($cacheKey);
        if (is_array($lookup)) {
            return $lookup;
        }

        // 2. Build vendor metadata
        $lookup = [];

        $descrTable = SnmpQuery::walk([
            'CISCO-ENTITY-ALARM-MIB::ceAlarmDescrSeverity',
            'CISCO-ENTITY-ALARM-MIB::ceAlarmDescrText',
        ])->table(2);

        foreach ($descrTable as $alarms) {
            foreach ($alarms as $alarmCode => $row) {
                $vendorSeverity = (int) (
                    $row['CISCO-ENTITY-ALARM-MIB::ceAlarmDescrSeverity'] ?? 4
                );

                $lookup[(int) $alarmCode] = [
                    // Vendor truth (kept for debug / tracing)
                    'vendor_severity' => $vendorSeverity,

                    // LibreNMS‑normalized severity (policy applied once)
                    'severity'  => match ($vendorSeverity) {
                        1, 2    => Severity::Error,    // Critical / Major
                        3       => Severity::Warning,  // Minor
                        4       => Severity::Info,     // Informational
                        default => Severity::Unknown,
                    },

                    // Vendor text
                    'text' => (string) (
                        $row['CISCO-ENTITY-ALARM-MIB::ceAlarmDescrText']
                        ?? "Alarm $alarmCode"
                    ),
                ];
            }
        }

        // 3. Cache with TTL (self-destructs if unused, rebuilt after reboot)
        Cache::put($cacheKey, $lookup, now()->addHours(24));

        \d_echo(">>> NeocomWatch alarm lookup built with " . count($lookup) . " entries <<<\n");
        \d_echo(print_r($lookup, true) . "\n");

        return $lookup;
    }

    
    /**
     * Decode a CISCO-ENTITY-ALARM-MIB ceAlarmList bitmap into active alarm codes.
     *
     * The input is an OCTET STRING returned by SNMP and may be represented as:
     *  - Hex-encoded string (64 hex chars, optionally with spaces, colons, or 0x prefix)
     *  - Raw binary string (32 bytes)
     *
     * NOTE:
     *   In a default LibreNMS installation, SNMP is invoked with parameters
     *   and/or libraries that render OCTET STRING values in textual hex form
     *   (for example: "0x00:01:00:00:..."), rather than passing raw binary
     *   data into PHP. Therefore, the hex-decoding path is the normal and
     *   expected case in production.
     *
     *   The raw-binary branch exists for completeness and defensive coding,
     *   in case the SNMP transport or invocation method changes.
     *
     * * Each set bit represents an active alarm, where:
     *   alarmCode = (byteIndex * 8) + bitIndex
     *
     * The returned array represents a set of active alarm codes, keyed by
     * numeric alarm code. This allows direct iteration and O(1) access when
     * joining with the alarm lookup table produced by getAlarmLookup().
     *
     * OUTPUT:
     *   array<int, true>   // keys = active alarm codes
     *
     * INPUT EXAMPLES:
     *   "0x00 01 00 00 ..."
     *   "00:01:00:00:..."
     *   "00010000..."
     *   <raw 32-byte binary OCTET STRING>   // uncommon with default SNMP settings
     *
     * OUTPUT:
     *   array<int, true>   // keys = active alarm codes
     *
     * @param  string $raw  SNMP-rendered OCTET STRING (hex text or binary)
     * @return array<int, true>  Active alarm codes as array keys
     */
    private function decodeAlarmBits(string $raw): array
    {
        $active = [];

        // Normalize: Remove spaces, colons, hex prefixes, and newlines
        $clean = str_replace([' ', ':', '0x', '0X', "\r", "\n"], '', $raw);
        $len = strlen($clean);

        if ($len === 64 && ctype_xdigit($clean)) {
            // Case 1: Hex-encoded (handles 64 clean chars or 96 chars with spaces)
            $binary = hex2bin($clean);
        } elseif (strlen($raw) === 32) {
            // Case 2: Raw binary data (32 bytes)
            $binary = $raw;
        } else {
            return [];
        }

        for ($byte = 0, $len = strlen($binary); $byte < $len; $byte++) {
            $v = ord($binary[$byte]);
            if ($v === 0) {
                continue;
            }

            for ($bit = 0; $bit < 8; $bit++) {
                if ($v & (1 << $bit)) {
                    $active[($byte * 8) + $bit] = true;
                }
            }
        }
        return $active;
    }
    
    /**
     * Load a JSON-encoded device-scoped state from LibreNMS device attributes.
     *
     * The state is stored per device and keyed by a caller-defined string.
     * If the attribute does not exist or is empty, an empty array is returned.
     *
     * HOW TO USE:
     *   $state = $this->loadState($device, 'my_unique_state_key');
     *
     * @param  Device $device  LibreNMS device model
     * @param  string $key     Attribute key used to store the state
     * @return array           Decoded state array (empty if unset)
     */
    private function loadState(Device $device, string $key): array
    {
        $value = $device->getAttrib($key);
        return $value ? json_decode($value, true) : [];
    }

    /**
     * Persist a device-scoped state as a JSON-encoded LibreNMS device attribute.
     *
     * This overwrites any previously stored value for the given key.
     * The state is intended to be opaque to LibreNMS and owned entirely
     * by the calling OS module.
     *
     * HOW TO USE:
     *   $this->saveState($device, 'my_unique_state_key', $state);
     *
     * @param Device $device  LibreNMS device model
     * @param string $key     Attribute key under which the state is stored
     * @param array  $value   State data to persist (will be JSON-encoded)
     */
    private function saveState(Device $device, string $key, array $value): void
    {
        $device->setAttrib($key, json_encode($value));
    }
    
}