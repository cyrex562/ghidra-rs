
undefined8 sqlite3_extended_result_codes(long param_1,int param_2)

{
  *(int *)(param_1 + 0x54) = (int)CONCAT71((uint7)(uint3)(-(uint)(param_2 != 0) >> 8),0xff);
  return 0;
}

