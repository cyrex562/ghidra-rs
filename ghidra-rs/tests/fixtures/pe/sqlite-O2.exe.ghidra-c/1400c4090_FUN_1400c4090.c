
void FUN_1400c4090(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  double *pdVar1;
  double dVar2;
  undefined4 uVar3;
  longlong lVar4;
  undefined1 (*pauVar5) [16];
  longlong lVar6;
  longlong *plVar7;
  int iVar8;
  ulonglong uVar9;
  uint uVar10;
  undefined4 local_48;
  
  lVar6 = *(longlong *)(*param_1 + 0x28);
  pdVar1 = (double *)*param_3;
  dVar2 = pdVar1[1];
  if (((ulonglong)dVar2 & 0x24) == 0) {
    if (((ulonglong)dVar2 & 8) == 0) {
      if ((((ulonglong)dVar2 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
        iVar8 = 0;
      }
      else {
        lVar4 = FUN_140034180((longlong)pdVar1);
        iVar8 = (int)lVar4;
      }
    }
    else {
      lVar4 = FUN_140034140(*pdVar1);
      iVar8 = (int)lVar4;
    }
  }
  else {
    iVar8 = SUB84(*pdVar1,0);
  }
  uVar10 = iVar8 + 1U & 0xfffffffe;
  pdVar1 = (double *)param_3[1];
  dVar2 = pdVar1[1];
  if (((ulonglong)dVar2 & 0x24) == 0) {
    if (((ulonglong)dVar2 & 8) == 0) {
      if ((((ulonglong)dVar2 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
        local_48 = 0;
      }
      else {
        lVar4 = FUN_140034180((longlong)pdVar1);
        local_48 = (undefined4)lVar4;
      }
    }
    else {
      lVar4 = FUN_140034140(*pdVar1);
      local_48 = (undefined4)lVar4;
    }
  }
  else {
    local_48 = SUB84(*pdVar1,0);
  }
  uVar9 = (ulonglong)(int)(uVar10 * 8 + 0x30);
  if (lVar6 == 0) {
    pauVar5 = (undefined1 (*) [16])FUN_140002c10(uVar9);
  }
  else {
    pauVar5 = (undefined1 (*) [16])FUN_14001cfd0(lVar6,uVar9);
  }
  if (pauVar5 == (undefined1 (*) [16])0x0) {
    plVar7 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar7 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar7 + 1) = 1;
    }
    else {
      FUN_140032c20(plVar7);
      plVar7 = (longlong *)*param_1;
    }
    *(undefined4 *)((longlong)param_1 + 0x24) = 7;
    lVar6 = plVar7[5];
    if ((*(char *)(lVar6 + 99) == '\0') && (*(char *)(lVar6 + 100) == '\0')) {
      *(undefined1 *)(lVar6 + 99) = 1;
      if (0 < *(int *)(lVar6 + 0xe4)) {
        *(undefined4 *)(lVar6 + 0x198) = 1;
      }
      *(int *)(lVar6 + 0x1a0) = *(int *)(lVar6 + 0x1a0) + 1;
      *(undefined2 *)(lVar6 + 0x1a4) = 0;
      if (*(longlong *)(lVar6 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(lVar6 + 0x160) + 0x18) = 7;
      }
    }
  }
  else {
    FUN_1400d1de0(pauVar5,0,uVar9);
    *(longlong *)*pauVar5 = lVar6;
    pdVar1 = (double *)param_3[2];
    dVar2 = pdVar1[1];
    if (((ulonglong)dVar2 & 0x24) == 0) {
      if (((ulonglong)dVar2 & 8) == 0) {
        if ((((ulonglong)dVar2 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
          uVar3 = 0;
        }
        else {
          lVar6 = FUN_140034180((longlong)pdVar1);
          uVar3 = (undefined4)lVar6;
        }
      }
      else {
        lVar6 = FUN_140034140(*pdVar1);
        uVar3 = (undefined4)lVar6;
      }
    }
    else {
      uVar3 = SUB84(*pdVar1,0);
    }
    *(undefined4 *)(*pauVar5 + 8) = uVar3;
    *(undefined4 *)(*pauVar5 + 0xc) = 0;
    pdVar1 = (double *)param_3[3];
    dVar2 = pdVar1[1];
    if (((ulonglong)dVar2 & 0x24) == 0) {
      if (((ulonglong)dVar2 & 8) == 0) {
        if ((((ulonglong)dVar2 & 0x12) == 0) || (pdVar1[2] == 0.0)) {
          uVar3 = 0;
        }
        else {
          lVar6 = FUN_140034180((longlong)pdVar1);
          uVar3 = (undefined4)lVar6;
        }
      }
      else {
        lVar6 = FUN_140034140(*pdVar1);
        uVar3 = (undefined4)lVar6;
      }
    }
    else {
      uVar3 = SUB84(*pdVar1,0);
    }
    *(undefined4 *)pauVar5[1] = uVar3;
    *(int *)(pauVar5[1] + 4) = iVar8;
    *(undefined4 *)(pauVar5[1] + 8) = local_48;
    pauVar5[1][0xc] = 0;
    *(undefined1 (**) [16])(pauVar5[2] + 8) = pauVar5 + 3;
    *(undefined1 **)pauVar5[2] = pauVar5[3] + (longlong)(int)uVar10 * 4;
    FUN_14000d700(param_1,(undefined8 *)pauVar5,0x30,'\0',FUN_1400c42e0);
  }
  return;
}

