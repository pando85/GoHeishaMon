/// Data-driven topic table for all 95 telemetry slots.
///
/// Each topic maps a byte position in the 203-byte frame to a decoder function
/// and metadata (name, unit, HA type, A2M compatibility name, etc.).
///
/// Special cases handled in decodeTopic():
/// - TOP1 (Pump_Flow): multi-byte getPumpFlow using data[169..170]
/// - TOP11 (Operations_Hours): big-endian uint16 from data[182..183]
/// - TOP12 (Operations_Counter): big-endian uint16 from data[179..180]
/// - TOP44 (Error): getErrorInfo using data[113..114]
/// - TOP90 (Room_Heater_Operations_Hours): big-endian uint16 from data[185..186]
/// - TOP91 (DHW_Heater_Operations_Hours): big-endian uint16 from data[188..189]

const std = @import("std");
const dec = @import("decoders.zig");

pub const TopicData = struct {
    index: u8,
    topic_name: []const u8,
    topic_bit: u8,
    topic_function: []const u8,
    topic_unit: []const u8,
    topic_a2m: []const u8,
    topic_type: []const u8, // "binary_sensor", "" (default sensor)
    topic_display_unit: []const u8,
    topic_value_template: []const u8,
};

pub const GO_COMPAT_TOPICS: usize = 95;
pub const NUMBER_OF_TOPICS: usize = 96;

pub const AllTopics: [NUMBER_OF_TOPICS]TopicData = .{
    // TOP0
    .{ .index = 0, .topic_name = "Heatpump_State", .topic_bit = 4, .topic_function = "getBit7and8", .topic_unit = "OffOn", .topic_a2m = "RunningStatus", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP1
    .{ .index = 1, .topic_name = "Pump_Flow", .topic_bit = 0, .topic_function = "unknown", .topic_unit = "LitersPerMin", .topic_a2m = "WaterFlow", .topic_type = "", .topic_display_unit = "L/m", .topic_value_template = "" },
    // TOP2
    .{ .index = 2, .topic_name = "Force_DHW_State", .topic_bit = 4, .topic_function = "getBit1and2", .topic_unit = "DisabledEnabled", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP3
    .{ .index = 3, .topic_name = "Quiet_Mode_Schedule", .topic_bit = 7, .topic_function = "getBit1and2", .topic_unit = "DisabledEnabled", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP4
    .{ .index = 4, .topic_name = "Operating_Mode_State", .topic_bit = 6, .topic_function = "getOpMode", .topic_unit = "OpModeDesc", .topic_a2m = "WorkingMode", .topic_type = "", .topic_display_unit = "", .topic_value_template = "{%- if value == \"0\" -%} Heat {%- elif value == \"1\" -%} Cool {%- elif value == \"2\" -%} Auto(Heat) {%- elif value == \"3\" -%} DHW {%- elif value == \"4\" -%} Heat+DHW {%- elif value == \"5\" -%} Cool+DHW {%- elif value == \"6\" -%} Auto(Heat)+DHW {%- elif value == \"7\" -%} Auto(Cool) {%- elif value == \"8\" -%} Auto(Cool)+DHW {%- endif -%}" },
    // TOP5
    .{ .index = 5, .topic_name = "Main_Inlet_Temp", .topic_bit = 143, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "WaterInleet", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP6
    .{ .index = 6, .topic_name = "Main_Outlet_Temp", .topic_bit = 144, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "WaterOutleet", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP7
    .{ .index = 7, .topic_name = "Main_Target_Temp", .topic_bit = 153, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP8
    .{ .index = 8, .topic_name = "Compressor_Freq", .topic_bit = 166, .topic_function = "getIntMinus1", .topic_unit = "Hertz", .topic_a2m = "", .topic_type = "", .topic_display_unit = "hz", .topic_value_template = "" },
    // TOP9
    .{ .index = 9, .topic_name = "DHW_Target_Temp", .topic_bit = 42, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "DailyWaterTankSetpointTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP10
    .{ .index = 10, .topic_name = "DHW_Temp", .topic_bit = 141, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "DailyWaterTankActualTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP11
    .{ .index = 11, .topic_name = "Operations_Hours", .topic_bit = 0, .topic_function = "unknown", .topic_unit = "Hours", .topic_a2m = "", .topic_type = "", .topic_display_unit = "h", .topic_value_template = "" },
    // TOP12
    .{ .index = 12, .topic_name = "Operations_Counter", .topic_bit = 0, .topic_function = "unknown", .topic_unit = "Counter", .topic_a2m = "", .topic_type = "", .topic_display_unit = "", .topic_value_template = "" },
    // TOP13
    .{ .index = 13, .topic_name = "Main_Schedule_State", .topic_bit = 5, .topic_function = "getBit1and2", .topic_unit = "DisabledEnabled", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP14
    .{ .index = 14, .topic_name = "Outside_Temp", .topic_bit = 142, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "OutdoorTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP15
    .{ .index = 15, .topic_name = "Heat_Power_Production", .topic_bit = 194, .topic_function = "getPower", .topic_unit = "Watt", .topic_a2m = "", .topic_type = "", .topic_display_unit = "W", .topic_value_template = "" },
    // TOP16
    .{ .index = 16, .topic_name = "Heat_Power_Consumption", .topic_bit = 193, .topic_function = "getPower", .topic_unit = "Watt", .topic_a2m = "", .topic_type = "", .topic_display_unit = "W", .topic_value_template = "" },
    // TOP17
    .{ .index = 17, .topic_name = "Powerful_Mode_Time", .topic_bit = 7, .topic_function = "getRight3bits", .topic_unit = "Powerfulmode", .topic_a2m = "", .topic_type = "", .topic_display_unit = "Min", .topic_value_template = "{{ (value | int) * 30 }}" },
    // TOP18
    .{ .index = 18, .topic_name = "Quiet_Mode_Level", .topic_bit = 7, .topic_function = "getBit3and4and5", .topic_unit = "Quietmode", .topic_a2m = "", .topic_type = "", .topic_display_unit = "", .topic_value_template = "{%- if value == \"4\" -%} Scheduled {%- else -%} {{ value }} {%- endif -%}" },
    // TOP19
    .{ .index = 19, .topic_name = "Holiday_Mode_State", .topic_bit = 5, .topic_function = "getBit3and4", .topic_unit = "HolidayState", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP20
    .{ .index = 20, .topic_name = "ThreeWay_Valve_State", .topic_bit = 111, .topic_function = "getBit7and8", .topic_unit = "Valve", .topic_a2m = "", .topic_type = "", .topic_display_unit = "", .topic_value_template = "{%- if value == \"0\" -%} Room {%- elif value == \"1\" -%} Tank {%- endif -%}" },
    // TOP21
    .{ .index = 21, .topic_name = "Outside_Pipe_Temp", .topic_bit = 158, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP22
    .{ .index = 22, .topic_name = "DHW_Heat_Delta", .topic_bit = 99, .topic_function = "getIntMinus128", .topic_unit = "Kelvin", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°K", .topic_value_template = "" },
    // TOP23
    .{ .index = 23, .topic_name = "Heat_Delta", .topic_bit = 84, .topic_function = "getIntMinus128", .topic_unit = "Kelvin", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°K", .topic_value_template = "" },
    // TOP24
    .{ .index = 24, .topic_name = "Cool_Delta", .topic_bit = 94, .topic_function = "getIntMinus128", .topic_unit = "Kelvin", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°K", .topic_value_template = "" },
    // TOP25
    .{ .index = 25, .topic_name = "DHW_Holiday_Shift_Temp", .topic_bit = 44, .topic_function = "getIntMinus128", .topic_unit = "Kelvin", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°K", .topic_value_template = "" },
    // TOP26
    .{ .index = 26, .topic_name = "Defrosting_State", .topic_bit = 111, .topic_function = "getBit5and6", .topic_unit = "DisabledEnabled", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP27
    .{ .index = 27, .topic_name = "Z1_Heat_Request_Temp", .topic_bit = 38, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "Zone1SetpointTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP28
    .{ .index = 28, .topic_name = "Z1_Cool_Request_Temp", .topic_bit = 39, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP29
    .{ .index = 29, .topic_name = "Z1_Heat_Curve_Target_High_Temp", .topic_bit = 75, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP30
    .{ .index = 30, .topic_name = "Z1_Heat_Curve_Target_Low_Temp", .topic_bit = 76, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP31
    .{ .index = 31, .topic_name = "Z1_Heat_Curve_Outside_High_Temp", .topic_bit = 78, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP32
    .{ .index = 32, .topic_name = "Z1_Heat_Curve_Outside_Low_Temp", .topic_bit = 77, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP33
    .{ .index = 33, .topic_name = "Room_Thermostat_Temp", .topic_bit = 156, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP34
    .{ .index = 34, .topic_name = "Z2_Heat_Request_Temp", .topic_bit = 40, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "Zone2SetpointTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP35
    .{ .index = 35, .topic_name = "Z2_Cool_Request_Temp", .topic_bit = 41, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP36
    .{ .index = 36, .topic_name = "Z1_Water_Temp", .topic_bit = 145, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "Zone1WaterTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP37
    .{ .index = 37, .topic_name = "Z2_Water_Temp", .topic_bit = 146, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "Zone2WaterTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP38
    .{ .index = 38, .topic_name = "Cool_Power_Production", .topic_bit = 196, .topic_function = "getPower", .topic_unit = "Watt", .topic_a2m = "", .topic_type = "", .topic_display_unit = "W", .topic_value_template = "" },
    // TOP39
    .{ .index = 39, .topic_name = "Cool_Power_Consumption", .topic_bit = 195, .topic_function = "getPower", .topic_unit = "Watt", .topic_a2m = "", .topic_type = "", .topic_display_unit = "W", .topic_value_template = "" },
    // TOP40
    .{ .index = 40, .topic_name = "DHW_Power_Production", .topic_bit = 198, .topic_function = "getPower", .topic_unit = "Watt", .topic_a2m = "", .topic_type = "", .topic_display_unit = "W", .topic_value_template = "" },
    // TOP41
    .{ .index = 41, .topic_name = "DHW_Power_Consumption", .topic_bit = 197, .topic_function = "getPower", .topic_unit = "Watt", .topic_a2m = "", .topic_type = "", .topic_display_unit = "W", .topic_value_template = "" },
    // TOP42
    .{ .index = 42, .topic_name = "Z1_Water_Target_Temp", .topic_bit = 147, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP43
    .{ .index = 43, .topic_name = "Z2_Water_Target_Temp", .topic_bit = 148, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP44
    .{ .index = 44, .topic_name = "Error", .topic_bit = 0, .topic_function = "unknown", .topic_unit = "ErrorState", .topic_a2m = "", .topic_type = "", .topic_display_unit = "", .topic_value_template = "" },
    // TOP45
    .{ .index = 45, .topic_name = "Room_Holiday_Shift_Temp", .topic_bit = 43, .topic_function = "getIntMinus128", .topic_unit = "Kelvin", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°K", .topic_value_template = "" },
    // TOP46
    .{ .index = 46, .topic_name = "Buffer_Temp", .topic_bit = 149, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "BufferTankTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP47
    .{ .index = 47, .topic_name = "Solar_Temp", .topic_bit = 150, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP48
    .{ .index = 48, .topic_name = "Pool_Temp", .topic_bit = 151, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP49
    .{ .index = 49, .topic_name = "Main_Hex_Outlet_Temp", .topic_bit = 154, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP50
    .{ .index = 50, .topic_name = "Discharge_Temp", .topic_bit = 155, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP51
    .{ .index = 51, .topic_name = "Inside_Pipe_Temp", .topic_bit = 157, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP52
    .{ .index = 52, .topic_name = "Defrost_Temp", .topic_bit = 159, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP53
    .{ .index = 53, .topic_name = "Eva_Outlet_Temp", .topic_bit = 160, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP54
    .{ .index = 54, .topic_name = "Bypass_Outlet_Temp", .topic_bit = 161, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP55
    .{ .index = 55, .topic_name = "Ipm_Temp", .topic_bit = 162, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP56
    .{ .index = 56, .topic_name = "Z1_Temp", .topic_bit = 139, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "Zone1ActualTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP57
    .{ .index = 57, .topic_name = "Z2_Temp", .topic_bit = 140, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "Zone2ActualTemperature", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP58
    .{ .index = 58, .topic_name = "DHW_Heater_State", .topic_bit = 9, .topic_function = "getBit5and6", .topic_unit = "BlockedFree", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP59
    .{ .index = 59, .topic_name = "Room_Heater_State", .topic_bit = 9, .topic_function = "getBit7and8", .topic_unit = "BlockedFree", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP60
    .{ .index = 60, .topic_name = "Internal_Heater_State", .topic_bit = 112, .topic_function = "getBit7and8", .topic_unit = "InactiveActive", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP61
    .{ .index = 61, .topic_name = "External_Heater_State", .topic_bit = 112, .topic_function = "getBit5and6", .topic_unit = "InactiveActive", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP62
    .{ .index = 62, .topic_name = "Fan1_Motor_Speed", .topic_bit = 173, .topic_function = "getIntMinus1Times10", .topic_unit = "RotationsPerMin", .topic_a2m = "", .topic_type = "", .topic_display_unit = "R/min", .topic_value_template = "" },
    // TOP63
    .{ .index = 63, .topic_name = "Fan2_Motor_Speed", .topic_bit = 174, .topic_function = "getIntMinus1Times10", .topic_unit = "RotationsPerMin", .topic_a2m = "", .topic_type = "", .topic_display_unit = "R/min", .topic_value_template = "" },
    // TOP64
    .{ .index = 64, .topic_name = "High_Pressure", .topic_bit = 163, .topic_function = "getIntMinus1Div5", .topic_unit = "Pressure", .topic_a2m = "", .topic_type = "", .topic_display_unit = "Kgf/cm2", .topic_value_template = "" },
    // TOP65
    .{ .index = 65, .topic_name = "Pump_Speed", .topic_bit = 171, .topic_function = "getIntMinus1Times50", .topic_unit = "RotationsPerMin", .topic_a2m = "PumpSpeed", .topic_type = "", .topic_display_unit = "R/mini", .topic_value_template = "" },
    // TOP66
    .{ .index = 66, .topic_name = "Low_Pressure", .topic_bit = 164, .topic_function = "getIntMinus1", .topic_unit = "Pressure", .topic_a2m = "", .topic_type = "", .topic_display_unit = "Kgf/cm2", .topic_value_template = "" },
    // TOP67
    .{ .index = 67, .topic_name = "Compressor_Current", .topic_bit = 165, .topic_function = "getIntMinus1Div5", .topic_unit = "Ampere", .topic_a2m = "", .topic_type = "", .topic_display_unit = "A", .topic_value_template = "" },
    // TOP68
    .{ .index = 68, .topic_name = "Force_Heater_State", .topic_bit = 5, .topic_function = "getBit5and6", .topic_unit = "InactiveActive", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP69
    .{ .index = 69, .topic_name = "Sterilization_State", .topic_bit = 117, .topic_function = "getBit5and6", .topic_unit = "InactiveActive", .topic_a2m = "", .topic_type = "binary_sensor", .topic_display_unit = "", .topic_value_template = "" },
    // TOP70
    .{ .index = 70, .topic_name = "Sterilization_Temp", .topic_bit = 100, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP71
    .{ .index = 71, .topic_name = "Sterilization_Max_Time", .topic_bit = 101, .topic_function = "getIntMinus1", .topic_unit = "Minutes", .topic_a2m = "", .topic_type = "", .topic_display_unit = "min", .topic_value_template = "" },
    // TOP72
    .{ .index = 72, .topic_name = "Z1_Cool_Curve_Target_High_Temp", .topic_bit = 86, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP73
    .{ .index = 73, .topic_name = "Z1_Cool_Curve_Target_Low_Temp", .topic_bit = 87, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP74
    .{ .index = 74, .topic_name = "Z1_Cool_Curve_Outside_High_Temp", .topic_bit = 88, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP75
    .{ .index = 75, .topic_name = "Z1_Cool_Curve_Outside_Low_Temp", .topic_bit = 89, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP76
    .{ .index = 76, .topic_name = "Heating_Mode", .topic_bit = 28, .topic_function = "getBit7and8", .topic_unit = "HeatCoolModeDesc", .topic_a2m = "", .topic_type = "", .topic_display_unit = "", .topic_value_template = "" },
    // TOP77
    .{ .index = 77, .topic_name = "Heating_Off_Outdoor_Temp", .topic_bit = 83, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP78
    .{ .index = 78, .topic_name = "Heater_On_Outdoor_Temp", .topic_bit = 85, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP79
    .{ .index = 79, .topic_name = "Heat_To_Cool_Temp", .topic_bit = 95, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP80
    .{ .index = 80, .topic_name = "Cool_To_Heat_Temp", .topic_bit = 96, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP81
    .{ .index = 81, .topic_name = "Cooling_Mode", .topic_bit = 28, .topic_function = "getBit5and6", .topic_unit = "HeatCoolModeDesc", .topic_a2m = "", .topic_type = "", .topic_display_unit = "", .topic_value_template = "" },
    // TOP82
    .{ .index = 82, .topic_name = "Z2_Heat_Curve_Target_High_Temp", .topic_bit = 79, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP83
    .{ .index = 83, .topic_name = "Z2_Heat_Curve_Target_Low_Temp", .topic_bit = 80, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP84
    .{ .index = 84, .topic_name = "Z2_Heat_Curve_Outside_High_Temp", .topic_bit = 81, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP85
    .{ .index = 85, .topic_name = "Z2_Heat_Curve_Outside_Low_Temp", .topic_bit = 82, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP86
    .{ .index = 86, .topic_name = "Z2_Cool_Curve_Target_High_Temp", .topic_bit = 90, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP87
    .{ .index = 87, .topic_name = "Z2_Cool_Curve_Target_Low_Temp", .topic_bit = 91, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP88
    .{ .index = 88, .topic_name = "Z2_Cool_Curve_Outside_High_Temp", .topic_bit = 92, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP89
    .{ .index = 89, .topic_name = "Z2_Cool_Curve_Outside_Low_Temp", .topic_bit = 93, .topic_function = "getIntMinus128", .topic_unit = "Celsius", .topic_a2m = "", .topic_type = "", .topic_display_unit = "°C", .topic_value_template = "" },
    // TOP90
    .{ .index = 90, .topic_name = "Room_Heater_Operations_Hours", .topic_bit = 0, .topic_function = "unknown", .topic_unit = "Hours", .topic_a2m = "", .topic_type = "", .topic_display_unit = "h", .topic_value_template = "" },
    // TOP91
    .{ .index = 91, .topic_name = "DHW_Heater_Operations_Hours", .topic_bit = 0, .topic_function = "unknown", .topic_unit = "Hours", .topic_a2m = "", .topic_type = "", .topic_display_unit = "h", .topic_value_template = "" },
    // TOP92
    .{ .index = 92, .topic_name = "Heat_Pump_Model", .topic_bit = 132, .topic_function = "unknown", .topic_unit = "Model", .topic_a2m = "", .topic_type = "", .topic_display_unit = "Model", .topic_value_template = "" },
    // TOP93
    .{ .index = 93, .topic_name = "Pump_Duty", .topic_bit = 172, .topic_function = "getIntMinus1", .topic_unit = "Duty", .topic_a2m = "", .topic_type = "", .topic_display_unit = "Duty", .topic_value_template = "" },
    // TOP94
    .{ .index = 94, .topic_name = "Zones_State", .topic_bit = 6, .topic_function = "getBit1and2", .topic_unit = "ZonesState", .topic_a2m = "", .topic_type = "", .topic_display_unit = "ZonesState", .topic_value_template = "" },
    // TOP115 (Heating circuit water pressure on K/L-Series)
    .{ .index = 95, .topic_name = "Water_Pressure", .topic_bit = 125, .topic_function = "getIntMinus1Div50", .topic_unit = "Bar", .topic_a2m = "", .topic_type = "", .topic_display_unit = "bar", .topic_value_template = "" },
};

/// Decode a single topic from the 203-byte data frame.
/// Returns the decoded value string written into `out_buf`.
pub fn decodeTopic(topic: *const TopicData, data: []const u8, out_buf: []u8) []const u8 {
    switch (topic.index) {
        1 => return dec.getPumpFlow(data, out_buf),
        11 => {
            // Big-endian uint16 from data[182..183] minus 1
            const val = (@as(i32, data[183]) << 8 | @as(i32, data[182])) - 1;
            const written = std.fmt.bufPrint(out_buf, "{d}", .{val}) catch unreachable;
            return written;
        },
        12 => {
            // Big-endian uint16 from data[179..180] minus 1
            const val = (@as(i32, data[180]) << 8 | @as(i32, data[179])) - 1;
            const written = std.fmt.bufPrint(out_buf, "{d}", .{val}) catch unreachable;
            return written;
        },
        44 => return dec.getErrorInfo(data, out_buf),
        90 => {
            // Big-endian uint16 from data[185..186] minus 1
            const val = (@as(i32, data[186]) << 8 | @as(i32, data[185])) - 1;
            const written = std.fmt.bufPrint(out_buf, "{d}", .{val}) catch unreachable;
            return written;
        },
        91 => {
            // Big-endian uint16 from data[188..189] minus 1
            const val = (@as(i32, data[189]) << 8 | @as(i32, data[188])) - 1;
            const written = std.fmt.bufPrint(out_buf, "{d}", .{val}) catch unreachable;
            return written;
        },
        else => {
            if (dec.getDecoderByName(topic.topic_function)) |fn_ptr| {
                return fn_ptr(data[topic.topic_bit], out_buf);
            }
            @memcpy(out_buf[0..2], "-1");
            return out_buf[0..2];
        },
    }
}
