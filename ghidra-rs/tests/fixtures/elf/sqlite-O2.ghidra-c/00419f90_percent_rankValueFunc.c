
void percent_rankValueFunc(long *param_1)

{
  double *pdVar1;
  undefined8 *puVar2;
  long *plVar3;
  double dVar4;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar3 = (long *)createAggContext(param_1,0x18);
  }
  else {
    plVar3 = *(long **)(param_1[2] + 0x10);
  }
  if (plVar3 != (long *)0x0) {
    *plVar3 = plVar3[1];
    if (plVar3[2] < 2) {
      puVar2 = (undefined8 *)*param_1;
      if ((*(byte *)((long)puVar2 + 9) & 0x24) != 0) {
        vdbeMemClearExternAndSetNull(puVar2);
      }
      *puVar2 = 0;
      *(undefined2 *)(puVar2 + 1) = 8;
      return;
    }
    pdVar1 = (double *)*param_1;
    dVar4 = (double)plVar3[1] / (double)(plVar3[2] + -1);
    if ((*(byte *)((long)pdVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(pdVar1 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(pdVar1);
    }
    if (((~(ulong)dVar4 & 0x7ff0000000000000) != 0) || (((ulong)dVar4 & 0xfffffffffffff) == 0)) {
      *pdVar1 = dVar4;
      *(undefined2 *)(pdVar1 + 1) = 8;
    }
  }
  return;
}

