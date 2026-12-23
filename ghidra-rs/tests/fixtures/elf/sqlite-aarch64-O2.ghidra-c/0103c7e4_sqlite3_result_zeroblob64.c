
undefined8 sqlite3_result_zeroblob64(undefined8 *param_1,ulong param_2)

{
  undefined8 uVar1;
  uint *puVar2;
  
  puVar2 = (uint *)*param_1;
  if ((ulong)(long)*(int *)(*(long *)(puVar2 + 10) + 0x88) < param_2) {
    uVar1 = 0x12;
  }
  else {
    if (((puVar2[2] & 0x2400) != 0) || (puVar2[8] != 0)) {
      vdbeMemClear(puVar2);
    }
    uVar1 = 0;
    *(undefined2 *)(puVar2 + 2) = 0x4010;
    puVar2[3] = 0;
    *puVar2 = (uint)param_2 & ((int)(uint)param_2 >> 0x1f ^ 0xffffffffU);
    *(undefined1 *)((long)puVar2 + 10) = 1;
    puVar2[4] = 0;
    puVar2[5] = 0;
  }
  return uVar1;
}

