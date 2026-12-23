
void renameColumnElistNames(long param_1,long *param_2,uint *param_3,long param_4)

{
  uint uVar1;
  byte bVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  long *plVar6;
  long *plVar7;
  
  if ((param_3 == (uint *)0x0) || (uVar1 = *param_3, (int)uVar1 < 1)) {
    return;
  }
  uVar3 = 0;
LAB_010ef2d4:
  if ((param_4 != 0) &&
     (lVar4 = *(long *)(param_3 + uVar3 * 6 + 4),
     (*(byte *)((long)param_3 + uVar3 * 0x18 + 0x19) & 3) == 0 && lVar4 != 0)) {
    lVar5 = 0;
    do {
      bVar2 = *(byte *)(lVar4 + lVar5);
      if (bVar2 == *(byte *)(param_4 + lVar5)) {
        if (bVar2 == 0) goto code_r0x010ef324;
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*(byte *)(param_4 + lVar5)]) break;
      lVar5 = lVar5 + 1;
    } while( true );
  }
  goto LAB_010ef2c8;
code_r0x010ef324:
  plVar6 = *(long **)(param_1 + 0x188);
  if (plVar6 != (long *)0x0) {
    plVar7 = (long *)(param_1 + 0x188);
    if (*plVar6 != lVar4) {
      do {
        plVar7 = plVar6;
        plVar6 = (long *)plVar7[3];
        if (plVar6 == (long *)0x0) goto LAB_010ef2c8;
      } while (*plVar6 != lVar4);
      plVar7 = plVar7 + 3;
    }
    *plVar7 = plVar6[3];
    lVar4 = param_2[1];
    lVar5 = *param_2;
    *param_2 = (long)plVar6;
    plVar6[3] = lVar5;
    *(int *)(param_2 + 1) = (int)lVar4 + 1;
  }
LAB_010ef2c8:
  uVar3 = uVar3 + 1;
  if (uVar3 == uVar1) {
    return;
  }
  goto LAB_010ef2d4;
}

