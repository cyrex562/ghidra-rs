
void renameColumnElistNames_part_0(long param_1,long *param_2,int *param_3,long param_4)

{
  long *plVar1;
  byte bVar2;
  int iVar3;
  long lVar4;
  long *plVar5;
  long lVar6;
  int iVar7;
  long *plVar8;
  
  iVar3 = *param_3;
  if (iVar3 < 1) {
    return;
  }
  plVar8 = (long *)(param_3 + 4);
  iVar7 = 0;
LAB_00414290:
  lVar4 = *plVar8;
  if (((*(byte *)((long)param_3 + (long)iVar7 * 0x18 + 0x19) & 3) == 0 && lVar4 != 0) &&
     (param_4 != 0)) {
    lVar6 = 0;
    do {
      bVar2 = *(byte *)(lVar4 + lVar6);
      if (bVar2 == *(byte *)(param_4 + lVar6)) {
        if (bVar2 == 0) goto code_r0x004142e0;
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*(byte *)(param_4 + lVar6)]) break;
      lVar6 = lVar6 + 1;
    } while( true );
  }
  goto joined_r0x00414337;
code_r0x004142e0:
  plVar1 = (long *)(param_1 + 0x188);
  for (plVar5 = *(long **)(param_1 + 0x188); plVar5 != (long *)0x0; plVar5 = (long *)plVar5[3]) {
    if (lVar4 == *plVar5) {
      *plVar1 = plVar5[3];
      plVar5[3] = *param_2;
      *(int *)(param_2 + 1) = (int)param_2[1] + 1;
      *param_2 = (long)plVar5;
      break;
    }
    plVar1 = plVar5 + 3;
  }
joined_r0x00414337:
  plVar8 = plVar8 + 3;
  iVar7 = iVar7 + 1;
  if (iVar7 == iVar3) {
    return;
  }
  goto LAB_00414290;
}

