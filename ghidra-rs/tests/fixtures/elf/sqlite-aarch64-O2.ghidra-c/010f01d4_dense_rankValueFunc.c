
void dense_rankValueFunc(undefined8 *param_1)

{
  long *plVar1;
  long lVar2;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    plVar1 = (long *)createAggContext(param_1,0x18);
  }
  else {
    plVar1 = *(long **)(param_1[2] + 0x10);
  }
  if (plVar1 != (long *)0x0) {
    lVar2 = *plVar1;
    if (plVar1[1] != 0) {
      lVar2 = lVar2 + 1;
      *plVar1 = lVar2;
      plVar1[1] = 0;
    }
    plVar1 = (long *)*param_1;
    if ((*(ushort *)(plVar1 + 1) & 0x2400) != 0) {
      vdbeReleaseAndSetInt64();
      return;
    }
    *plVar1 = lVar2;
    *(undefined2 *)(plVar1 + 1) = 4;
  }
  return;
}

