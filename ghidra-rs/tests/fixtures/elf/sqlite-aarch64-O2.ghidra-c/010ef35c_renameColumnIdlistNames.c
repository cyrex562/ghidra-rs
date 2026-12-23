
void renameColumnIdlistNames(long param_1,long *param_2,long *param_3,long param_4)

{
  uint uVar1;
  byte bVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long *plVar7;
  long *plVar8;
  
  if ((param_3 == (long *)0x0) || (uVar1 = *(uint *)(param_3 + 1), (int)uVar1 < 1)) {
    return;
  }
  lVar4 = *param_3;
  uVar3 = 0;
LAB_010ef3b4:
  if ((param_4 != 0) && (lVar5 = *(long *)(lVar4 + uVar3 * 0x10), lVar5 != 0)) {
    lVar6 = 0;
    do {
      bVar2 = *(byte *)(lVar5 + lVar6);
      if (bVar2 == *(byte *)(param_4 + lVar6)) {
        if (bVar2 == 0) goto code_r0x010ef3f4;
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*(byte *)(param_4 + lVar6)]) break;
      lVar6 = lVar6 + 1;
    } while( true );
  }
  goto LAB_010ef3a8;
code_r0x010ef3f4:
  plVar7 = *(long **)(param_1 + 0x188);
  if (plVar7 != (long *)0x0) {
    plVar8 = (long *)(param_1 + 0x188);
    if (*plVar7 != lVar5) {
      do {
        plVar8 = plVar7;
        plVar7 = (long *)plVar8[3];
        if (plVar7 == (long *)0x0) goto LAB_010ef3a8;
      } while (*plVar7 != lVar5);
      plVar8 = plVar8 + 3;
    }
    *plVar8 = plVar7[3];
    lVar5 = param_2[1];
    lVar6 = *param_2;
    *param_2 = (long)plVar7;
    plVar7[3] = lVar6;
    *(int *)(param_2 + 1) = (int)lVar5 + 1;
  }
LAB_010ef3a8:
  uVar3 = uVar3 + 1;
  if (uVar3 == uVar1) {
    return;
  }
  goto LAB_010ef3b4;
}

