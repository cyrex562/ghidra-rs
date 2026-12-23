
ulonglong FUN_14000bbe0(longlong *param_1,char *param_2,longlong *param_3,longlong *param_4)

{
  uint uVar1;
  int iVar2;
  longlong *plVar3;
  undefined8 *puVar4;
  undefined4 extraout_var;
  undefined4 extraout_var_00;
  longlong lVar5;
  undefined4 extraout_var_01;
  ulonglong uVar6;
  longlong *plVar7;
  ulonglong uVar8;
  undefined8 *local_30;
  
  if (*(uint *)(param_1 + 6) != 0) {
    return (ulonglong)*(uint *)(param_1 + 6);
  }
  if (DAT_14011cbb8 != (code *)0x0) {
    uVar1 = (*DAT_14011cbb8)(400);
    param_3 = (longlong *)((ulonglong)param_3 & 0xffffffff);
    param_4 = (longlong *)(ulonglong)uVar1;
    if (uVar1 != 0) {
      return 10;
    }
  }
  if (*(byte *)((longlong)param_1 + 0x15) < 3) {
    return 0;
  }
  if ((char)param_1[2] == '\0') {
LAB_14000bd3b:
    if (param_1[0x24] == 0) {
      plVar7 = param_3;
      uVar1 = FUN_14002c800((longlong)param_1);
      if (uVar1 != 0) {
        return CONCAT44(extraout_var,uVar1);
      }
      uVar6 = FUN_14002c930((longlong)param_1,param_2);
      if ((int)uVar6 != 0) {
        return uVar6;
      }
      iVar2 = FUN_140023250((longlong)param_1,(longlong *)0x0,plVar7,param_4);
      if (iVar2 != 0) {
        return CONCAT44(extraout_var_00,iVar2);
      }
      lVar5 = FUN_140028530((longlong *)param_1[0x23]);
      iVar2 = FUN_1400234b0(param_1,lVar5);
      if (iVar2 != 0) {
        return CONCAT44(extraout_var_01,iVar2);
      }
      FUN_140028d20((undefined8 *)param_1[0x23]);
      uVar1 = *(uint *)(param_1 + 4);
      if (*(uint *)(param_1 + 5) < uVar1) {
        uVar6 = param_1[0x18];
        if (((longlong)(int)DAT_14011ca20 | uVar6) >> 0x20 == 0) {
          iVar2 = (int)((ulonglong)DAT_14011ca20 / (uVar6 & 0xffffffff));
        }
        else {
          iVar2 = (int)((longlong)(int)DAT_14011ca20 / (longlong)uVar6);
        }
        uVar6 = FUN_140028a40((longlong)param_1,uVar1 - (uVar1 == iVar2 + 1U));
        if ((int)uVar6 != 0) {
          return uVar6;
        }
      }
      if ((int)param_3 != 0) goto LAB_14000bd20;
      uVar6 = FUN_14000bf00((longlong)param_1,param_2);
    }
    else {
      local_30 = (undefined8 *)0x0;
      puVar4 = (undefined8 *)FUN_140028530((longlong *)param_1[0x23]);
      if (puVar4 == (undefined8 *)0x0) {
        (*(code *)param_1[0x21])(param_1,1,&local_30,0);
        local_30[4] = 0;
        puVar4 = local_30;
      }
      uVar6 = FUN_140022930((longlong)param_1,(longlong)puVar4,(ulonglong)*(uint *)(param_1 + 4),
                            (longlong *)0x1);
      if (local_30 != (undefined8 *)0x0) {
        uVar6 = uVar6 & 0xffffffff;
        if ((*(byte *)((longlong)local_30 + 0x34) & 0x20) == 0) {
          FUN_1400208a0(local_30);
        }
        else {
          lVar5 = local_30[5];
          *(int *)(lVar5 + 0x98) = *(int *)(lVar5 + 0x98) + -1;
          local_30[4] = *(undefined8 *)(lVar5 + 0xa8);
          *(undefined8 **)(lVar5 + 0xa8) = local_30;
          (**(code **)(**(longlong **)(lVar5 + 0x48) + 0x90))
                    (*(longlong **)(lVar5 + 0x48),
                     (ulonglong)(*(int *)(local_30 + 6) - 1) * *(longlong *)(lVar5 + 0xc0),
                     local_30[1]);
        }
      }
      if ((int)uVar6 == 0) {
        uVar6 = uVar6 & 0xffffffff;
        FUN_140028d20((undefined8 *)param_1[0x23]);
      }
    }
    if ((int)uVar6 != 0) {
      return uVar6;
    }
  }
  else {
    if (*(longlong *)param_1[9] != 0) {
      plVar7 = (longlong *)param_1[0x23];
      param_4 = (longlong *)(longlong)*(int *)((longlong)plVar7 + 0x1c);
      if ((longlong)param_4 < 0) {
        uVar8 = (longlong)param_4 * -0x400;
        uVar6 = (longlong)(int)plVar7[5] + (longlong)*(int *)((longlong)plVar7 + 0x24);
        if ((uVar8 | uVar6) >> 0x20 == 0) {
          plVar3 = (longlong *)((uVar8 & 0xffffffff) / (uVar6 & 0xffffffff));
        }
        else {
          plVar3 = (longlong *)((longlong)uVar8 / (longlong)uVar6);
        }
        param_4 = (longlong *)0x3b9aca00;
        if ((longlong)plVar3 < 1000000000) {
          param_4 = plVar3;
        }
      }
      uVar6 = 0;
      for (lVar5 = *plVar7; lVar5 != 0; lVar5 = *(longlong *)(lVar5 + 0x38)) {
        uVar6 = uVar6 + 100;
      }
      iVar2 = (int)param_4;
      if (iVar2 != 0) {
        if ((uVar6 | (longlong)iVar2) >> 0x20 == 0) {
          iVar2 = (int)((uVar6 & 0xffffffff) / ((ulonglong)param_4 & 0xffffffff));
        }
        else {
          iVar2 = (int)((longlong)uVar6 / (longlong)iVar2);
        }
        if (0x18 < iVar2) goto LAB_14000bd3b;
      }
    }
    for (lVar5 = param_1[0xe]; lVar5 != 0; lVar5 = *(longlong *)(lVar5 + 0x40)) {
      *(undefined4 *)(lVar5 + 0x18) = 1;
    }
  }
LAB_14000bd20:
  if (param_1[0x24] == 0) {
    *(undefined1 *)((longlong)param_1 + 0x15) = 5;
  }
  return 0;
}

