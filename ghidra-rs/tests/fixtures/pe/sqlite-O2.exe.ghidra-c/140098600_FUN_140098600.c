
void FUN_140098600(ulonglong *param_1,longlong param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  longlong *plVar3;
  longlong lVar4;
  uint *puVar5;
  int iVar6;
  longlong *plVar7;
  longlong lVar8;
  int *piVar9;
  int iVar10;
  
  if (((*(int *)(param_2 + 0x38) + *(int *)(param_2 + 0x28) != 0) && ((int)param_1[6] == 0)) &&
     (*(char *)(*param_1 + 99) == '\0')) {
    plVar3 = (longlong *)param_1[2];
    uVar1 = *(undefined4 *)(param_2 + 0x10);
    uVar2 = *(undefined4 *)(param_2 + 0x14);
    iVar10 = (int)plVar3[0x13];
    lVar8 = (longlong)iVar10;
    if (iVar10 < *(int *)((longlong)plVar3 + 0x9c)) {
      *(int *)(plVar3 + 0x13) = iVar10 + 1;
      lVar4 = plVar3[0x12];
      *(undefined8 *)(lVar4 + lVar8 * 0x18) = 0x49;
      *(undefined4 *)(lVar4 + 8 + lVar8 * 0x18) = uVar1;
      *(undefined4 *)(lVar4 + 0xc + lVar8 * 0x18) = uVar2;
      *(undefined8 *)(lVar4 + 0x10 + lVar8 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar3,0x49,0,uVar1,uVar2);
    }
    if (0 < *(int *)(param_2 + 0x38)) {
      piVar9 = (int *)(*(longlong *)(param_2 + 0x30) + 0x18);
      iVar10 = 0;
      do {
        if (-1 < piVar9[-1]) {
          puVar5 = *(uint **)(*(longlong *)(piVar9 + -6) + 0x20);
          if ((puVar5 == (uint *)0x0) || (*puVar5 != 1)) {
            FUN_1400117e0((longlong *)param_1);
            piVar9[-1] = -1;
          }
          else {
            plVar7 = FUN_140091270(param_1,puVar5,0,0);
            iVar6 = FUN_140073cc0(plVar3,0x73,piVar9[-1],0,0,plVar7,0xfffffff7);
            *piVar9 = iVar6;
            FUN_14007d180(param_1,'\0',"USE TEMP B-TREE FOR %s(DISTINCT)",
                          *(undefined8 *)(*(longlong *)(piVar9 + -4) + 0x38));
          }
        }
        iVar10 = iVar10 + 1;
        piVar9 = piVar9 + 8;
      } while (iVar10 < *(int *)(param_2 + 0x38));
    }
  }
  return;
}

