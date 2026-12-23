
void FUN_1400a9000(longlong *param_1,longlong param_2,uint param_3,uint param_4,int param_5,
                  undefined8 *param_6)

{
  short sVar1;
  uint uVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  longlong lVar6;
  int iVar7;
  uint uVar8;
  ulonglong uVar9;
  char *pcVar10;
  
  if (param_5 == 0) {
LAB_1400a9049:
    if (1 < param_3) goto LAB_1400a904e;
LAB_1400a9080:
    if (param_3 != 0) goto LAB_1400a90a1;
    bVar3 = true;
  }
  else {
    uVar2 = *(uint *)(param_1 + 3);
    if (uVar2 + 5 < *(uint *)(param_1 + 2)) {
      *(uint *)(param_1 + 3) = uVar2 + 5;
      lVar6 = param_1[1];
      *(undefined1 *)(lVar6 + 4 + (ulonglong)uVar2) = 0x20;
      *(undefined4 *)(lVar6 + (ulonglong)uVar2) = 0x444e4120;
      goto LAB_1400a9049;
    }
    FUN_140005af0(param_1,(undefined8 *)" AND ",5);
    if (param_3 < 2) goto LAB_1400a9080;
LAB_1400a904e:
    uVar2 = *(uint *)(param_1 + 3);
    uVar4 = uVar2 + 1;
    if (uVar4 < *(uint *)(param_1 + 2)) {
      *(uint *)(param_1 + 3) = uVar4;
      *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = 0x28;
    }
    else {
      FUN_140005af0(param_1,(undefined8 *)&DAT_140105d22,1);
    }
LAB_1400a90a1:
    uVar9 = (ulonglong)param_4;
    sVar1 = *(short *)(*(longlong *)(param_2 + 8) + uVar9 * 2);
    if (sVar1 == -2) {
      pcVar10 = "<expr>";
LAB_1400a90ea:
      uVar4 = FUN_1400d1d60((longlong)pcVar10);
      uVar8 = uVar4 & 0x3fffffff;
      uVar2 = *(uint *)(param_1 + 3);
      uVar5 = uVar2 + uVar8;
      if (uVar5 < *(uint *)(param_1 + 2)) {
        if (uVar8 != 0) {
          *(uint *)(param_1 + 3) = uVar5;
          FUN_1400d2d90((undefined8 *)((ulonglong)uVar2 + param_1[1]),(undefined8 *)pcVar10,
                        (ulonglong)(uVar4 & 0x3fffffff));
        }
      }
      else {
LAB_1400a9134:
        FUN_140005af0(param_1,(undefined8 *)pcVar10,uVar8);
      }
    }
    else {
      if (sVar1 == -1) {
        pcVar10 = "rowid";
        goto LAB_1400a90ea;
      }
      pcVar10 = *(char **)(*(longlong *)(*(longlong *)(param_2 + 0x18) + 8) + (longlong)sVar1 * 0x18
                          );
      if (pcVar10 != (char *)0x0) goto LAB_1400a90ea;
      if (*(uint *)(param_1 + 2) <= *(uint *)(param_1 + 3)) {
        pcVar10 = (char *)0x0;
        uVar8 = 0;
        goto LAB_1400a9134;
      }
    }
    if (param_3 == 1) {
      bVar3 = false;
    }
    else {
      lVar6 = (ulonglong)param_3 - 1;
      do {
        uVar9 = uVar9 + 1;
        uVar2 = *(uint *)(param_1 + 3);
        uVar4 = uVar2 + 1;
        if (uVar4 < *(uint *)(param_1 + 2)) {
          *(uint *)(param_1 + 3) = uVar4;
          *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = 0x2c;
        }
        else {
          FUN_140005af0(param_1,(undefined8 *)&DAT_140105275,1);
        }
        sVar1 = *(short *)(*(longlong *)(param_2 + 8) + uVar9 * 2);
        pcVar10 = "<expr>";
        if (sVar1 == -2) {
LAB_1400a9209:
          uVar4 = FUN_1400d1d60((longlong)pcVar10);
          uVar8 = uVar4 & 0x3fffffff;
          uVar2 = *(uint *)(param_1 + 3);
          uVar5 = uVar2 + uVar8;
          if (uVar5 < *(uint *)(param_1 + 2)) {
            if (uVar8 != 0) {
              *(uint *)(param_1 + 3) = uVar5;
              FUN_1400d2d90((undefined8 *)((ulonglong)uVar2 + param_1[1]),(undefined8 *)pcVar10,
                            (ulonglong)(uVar4 & 0x3fffffff));
            }
          }
          else {
LAB_1400a9170:
            FUN_140005af0(param_1,(undefined8 *)pcVar10,uVar8);
          }
        }
        else {
          if (sVar1 == -1) {
            pcVar10 = "rowid";
            goto LAB_1400a9209;
          }
          pcVar10 = *(char **)(*(longlong *)(*(longlong *)(param_2 + 0x18) + 8) +
                              (longlong)sVar1 * 0x18);
          if (pcVar10 != (char *)0x0) goto LAB_1400a9209;
          if (*(uint *)(param_1 + 2) <= *(uint *)(param_1 + 3)) {
            pcVar10 = (char *)0x0;
            uVar8 = 0;
            goto LAB_1400a9170;
          }
        }
        lVar6 = lVar6 + -1;
      } while (lVar6 != 0);
      if (1 < param_3) {
        uVar2 = *(uint *)(param_1 + 3);
        uVar4 = uVar2 + 1;
        if (uVar4 < *(uint *)(param_1 + 2)) {
          *(uint *)(param_1 + 3) = uVar4;
          *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = 0x29;
        }
        else {
          FUN_140005af0(param_1,(undefined8 *)&DAT_1400fe95d,1);
        }
        uVar2 = *(uint *)(param_1 + 3);
        uVar4 = uVar2 + 1;
        if (uVar4 < *(uint *)(param_1 + 2)) {
          *(uint *)(param_1 + 3) = uVar4;
          *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = *(undefined1 *)param_6;
        }
        else {
          FUN_140005af0(param_1,param_6,1);
        }
        uVar2 = *(uint *)(param_1 + 3);
        uVar4 = uVar2 + 1;
        if (uVar4 < *(uint *)(param_1 + 2)) {
          *(uint *)(param_1 + 3) = uVar4;
          *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = 0x28;
        }
        else {
          FUN_140005af0(param_1,(undefined8 *)&DAT_140105d22,1);
        }
        goto LAB_1400a9340;
      }
      bVar3 = false;
    }
  }
  uVar2 = *(uint *)(param_1 + 3);
  uVar4 = uVar2 + 1;
  if (uVar4 < *(uint *)(param_1 + 2)) {
    *(uint *)(param_1 + 3) = uVar4;
    *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = *(undefined1 *)param_6;
  }
  else {
    FUN_140005af0(param_1,param_6,1);
  }
  if (bVar3) {
    return;
  }
LAB_1400a9340:
  uVar2 = *(uint *)(param_1 + 3);
  uVar4 = uVar2 + 1;
  if (uVar4 < *(uint *)(param_1 + 2)) {
    *(uint *)(param_1 + 3) = uVar4;
    *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = 0x3f;
  }
  else {
    FUN_140005af0(param_1,(undefined8 *)&DAT_1400fe970,1);
  }
  if (param_3 != 1) {
    iVar7 = param_3 - 1;
    do {
      while( true ) {
        uVar2 = *(uint *)(param_1 + 3);
        uVar4 = uVar2 + 1;
        if (uVar4 < *(uint *)(param_1 + 2)) {
          *(uint *)(param_1 + 3) = uVar4;
          *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = 0x2c;
        }
        else {
          FUN_140005af0(param_1,(undefined8 *)&DAT_140105275,1);
        }
        uVar2 = *(uint *)(param_1 + 3);
        uVar4 = uVar2 + 1;
        if (uVar4 < *(uint *)(param_1 + 2)) break;
        FUN_140005af0(param_1,(undefined8 *)&DAT_1400fe970,1);
        iVar7 = iVar7 + -1;
        if (iVar7 == 0) goto LAB_1400a9402;
      }
      *(uint *)(param_1 + 3) = uVar4;
      *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = 0x3f;
      iVar7 = iVar7 + -1;
    } while (iVar7 != 0);
LAB_1400a9402:
    if (1 < param_3) {
      uVar2 = *(uint *)(param_1 + 3);
      uVar4 = uVar2 + 1;
      if (*(uint *)(param_1 + 2) <= uVar4) {
        FUN_140005af0(param_1,(undefined8 *)&DAT_1400fe95d,1);
        return;
      }
      *(uint *)(param_1 + 3) = uVar4;
      *(undefined1 *)(param_1[1] + (ulonglong)uVar2) = 0x29;
    }
  }
  return;
}

