
void sqlite3_result_zeroblob(undefined8 *param_1,uint param_2)

{
  uint *puVar1;
  
  puVar1 = (uint *)*param_1;
  if (((puVar1[2] & 0x2400) != 0) || (puVar1[8] != 0)) {
    vdbeMemClear(puVar1);
  }
  puVar1[3] = 0;
  *(undefined2 *)(puVar1 + 2) = 0x4010;
  *puVar1 = param_2 & ((int)param_2 >> 0x1f ^ 0xffffffffU);
  *(undefined1 *)((long)puVar1 + 10) = 1;
  puVar1[4] = 0;
  puVar1[5] = 0;
  return;
}

