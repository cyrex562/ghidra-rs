
ulong sqlite3_bind_int64(long param_1,int param_2,undefined8 param_3)

{
  ulong uVar1;
  undefined8 *puVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 != 0) {
    return uVar1;
  }
  puVar2 = (undefined8 *)(((long)param_2 + -1) * 0x38 + *(long *)(param_1 + 0x88));
  if ((*(byte *)((long)puVar2 + 9) & 0x24) == 0) {
    *puVar2 = param_3;
    *(undefined2 *)(puVar2 + 1) = 4;
    return uVar1;
  }
  vdbeReleaseAndSetInt64(puVar2,param_3);
  return uVar1 & 0xffffffff;
}

