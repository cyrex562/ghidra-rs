
void releasePage_part_0_isra_0(long param_1)

{
  int iVar1;
  long lVar2;
  long *plVar3;
  
  if ((*(byte *)(param_1 + 0x34) & 0x20) == 0) {
    sqlite3PcacheRelease();
    return;
  }
  lVar2 = *(long *)(param_1 + 0x28);
  *(int *)(lVar2 + 0x98) = *(int *)(lVar2 + 0x98) + -1;
  plVar3 = *(long **)(lVar2 + 0x48);
  iVar1 = *(int *)(param_1 + 0x30);
  *(undefined8 *)(param_1 + 0x20) = *(undefined8 *)(lVar2 + 0xa8);
  *(long *)(lVar2 + 0xa8) = param_1;
                    /* WARNING: Could not recover jumptable at 0x00413736. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*plVar3 + 0x90))
            (plVar3,(ulong)(iVar1 - 1) * *(long *)(lVar2 + 0xc0),*(undefined8 *)(param_1 + 8));
  return;
}

