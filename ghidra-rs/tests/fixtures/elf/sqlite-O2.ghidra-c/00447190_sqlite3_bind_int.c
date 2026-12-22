
ulong sqlite3_bind_int(long param_1,int param_2,int param_3)

{
  ulong uVar1;
  long *plVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 != 0) {
    return uVar1;
  }
  plVar2 = (long *)(((long)param_2 + -1) * 0x38 + *(long *)(param_1 + 0x88));
  if ((*(byte *)((long)plVar2 + 9) & 0x24) == 0) {
    *plVar2 = (long)param_3;
    *(undefined2 *)(plVar2 + 1) = 4;
    return uVar1;
  }
  vdbeReleaseAndSetInt64();
  return uVar1 & 0xffffffff;
}

