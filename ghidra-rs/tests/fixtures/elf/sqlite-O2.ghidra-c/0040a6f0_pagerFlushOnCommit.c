
ulong pagerFlushOnCommit(long param_1,int param_2)

{
  uint uVar1;
  long *plVar2;
  long lVar3;
  ulong uVar4;
  int iVar5;
  ulong uVar6;
  
  uVar6 = 1;
  if (((*(char *)(param_1 + 0x10) != '\0') && (uVar6 = 0, param_2 != 0)) &&
     (**(long **)(param_1 + 0x48) != 0)) {
    plVar2 = *(long **)(param_1 + 0x118);
    uVar1 = *(uint *)((long)plVar2 + 0x1c);
    uVar6 = (ulong)uVar1;
    if ((int)uVar1 < 0) {
      uVar4 = ((long)(int)uVar1 * -0x400) / (long)((int)plVar2[5] + *(int *)((long)plVar2 + 0x24));
      uVar6 = 1000000000;
      if ((long)uVar4 < 0x3b9aca01) {
        uVar6 = uVar4;
      }
    }
    iVar5 = 0;
    for (lVar3 = *plVar2; lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x38)) {
      iVar5 = iVar5 + 1;
    }
    if ((int)uVar6 != 0) {
      uVar6 = (ulong)(0x18 < (int)(((long)iVar5 * 100) / (long)(int)uVar6));
    }
  }
  return uVar6 & 0xffffffff;
}

