
ulong vdbeCloseStatement(long *param_1,int param_2)

{
  long lVar1;
  undefined8 *puVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  ulong uVar6;
  long lVar7;
  
  lVar1 = *param_1;
  iVar3 = (int)param_1[9] + -1;
  if (*(int *)(lVar1 + 0x28) < 1) {
    *(int *)(lVar1 + 0x2e4) = *(int *)(lVar1 + 0x2e4) + -1;
    *(undefined4 *)(param_1 + 9) = 0;
LAB_004559e0:
    if (param_2 != 2) {
      uVar6 = sqlite3VtabSavepoint(lVar1,1,iVar3);
      return uVar6;
    }
    uVar5 = sqlite3VtabSavepoint(lVar1,2,iVar3);
    if (uVar5 == 0) {
      uVar5 = sqlite3VtabSavepoint(lVar1,1,iVar3);
    }
  }
  else {
    lVar7 = 0;
    uVar5 = 0;
    do {
      puVar2 = *(undefined8 **)(lVar7 * 0x20 + *(long *)(lVar1 + 0x20) + 8);
      if (puVar2 != (undefined8 *)0x0) {
        if (param_2 == 2) {
          if (*(char *)(puVar2 + 2) != '\x02') goto LAB_00455931;
          uVar4 = sqlite3BtreeSavepoint_part_0_isra_0(*puVar2,puVar2[1],2,iVar3);
          if (uVar4 == 0) goto LAB_0045592b;
        }
        else {
LAB_0045592b:
          if (*(char *)(puVar2 + 2) == '\x02') {
            uVar4 = sqlite3BtreeSavepoint_part_0_isra_0(*puVar2,puVar2[1],1,iVar3);
          }
          else {
LAB_00455931:
            uVar4 = 0;
          }
        }
        if (uVar5 == 0) {
          uVar5 = uVar4;
        }
      }
      lVar7 = lVar7 + 1;
    } while ((int)lVar7 < *(int *)(lVar1 + 0x28));
    *(int *)(lVar1 + 0x2e4) = *(int *)(lVar1 + 0x2e4) + -1;
    *(undefined4 *)(param_1 + 9) = 0;
    if (uVar5 == 0) goto LAB_004559e0;
    if (param_2 != 2) goto LAB_00455969;
  }
  lVar7 = param_1[0xd];
  *(long *)(lVar1 + 0x2e8) = param_1[0xc];
  *(long *)(lVar1 + 0x2f0) = lVar7;
LAB_00455969:
  return (ulong)uVar5;
}

