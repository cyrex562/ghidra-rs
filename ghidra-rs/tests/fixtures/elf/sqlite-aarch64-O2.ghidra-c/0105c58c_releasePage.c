
void releasePage(long param_1)

{
  int iVar1;
  long *plVar2;
  undefined8 uVar3;
  code *UNRECOVERED_JUMPTABLE;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  
  if (param_1 == 0) {
    return;
  }
  lVar4 = *(long *)(param_1 + 0x70);
  if ((*(ushort *)(lVar4 + 0x34) >> 5 & 1) == 0) {
    sqlite3PcacheRelease(lVar4);
    return;
  }
  lVar5 = *(long *)(lVar4 + 0x28);
  iVar1 = *(int *)(lVar4 + 0x30);
  uVar3 = *(undefined8 *)(lVar4 + 8);
  lVar6 = *(long *)(lVar5 + 0xc0);
  plVar2 = *(long **)(lVar5 + 0x48);
  lVar7 = *plVar2;
  *(int *)(lVar5 + 0x98) = *(int *)(lVar5 + 0x98) + -1;
  *(undefined8 *)(lVar4 + 0x20) = *(undefined8 *)(lVar5 + 0xa8);
  UNRECOVERED_JUMPTABLE = *(code **)(lVar7 + 0x90);
  *(long *)(lVar5 + 0xa8) = lVar4;
                    /* WARNING: Could not recover jumptable at 0x0105c5e4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(plVar2,lVar6 * (ulong)(iVar1 - 1),uVar3);
  return;
}

