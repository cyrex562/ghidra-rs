
int FUN_14008b730(ulonglong *param_1,longlong param_2,int param_3,int param_4,int param_5,
                 uint *param_6,longlong param_7,int param_8)

{
  ushort uVar1;
  short sVar2;
  int iVar3;
  longlong *plVar4;
  char *pcVar5;
  byte bVar6;
  short sVar7;
  byte *pbVar8;
  longlong lVar9;
  uint uVar10;
  longlong lVar11;
  ulonglong uVar12;
  int iVar13;
  
  plVar4 = (longlong *)param_1[2];
  if (param_6 != (uint *)0x0) {
    pcVar5 = *(char **)(param_2 + 0x48);
    if (pcVar5 == (char *)0x0) {
      *param_6 = 0;
    }
    else {
      uVar10 = *(int *)((longlong)param_1 + 0x44) - 1;
      *(uint *)((longlong)param_1 + 0x44) = uVar10;
      *param_6 = uVar10;
      *(int *)(param_1 + 8) = param_3 + 1;
      uVar10 = *param_6;
      uVar12 = *param_1;
      pbVar8 = (byte *)FUN_14007fd20(uVar12,pcVar5,0,(undefined8 *)0x0);
      if (*(char *)(uVar12 + 99) == '\0') {
        FUN_14007a650(param_1,pbVar8,(ulonglong)uVar10,0x10);
      }
      if (pbVar8 != (byte *)0x0) {
        FUN_14004fd70(uVar12,(char *)pbVar8);
      }
      *(undefined4 *)(param_1 + 8) = 0;
      param_7 = 0;
    }
  }
  if ((param_5 == 0) || (lVar9 = 0x5e, (*(byte *)(param_2 + 100) & 8) == 0)) {
    lVar9 = 0x60;
  }
  uVar1 = *(ushort *)(param_2 + lVar9);
  uVar10 = (uint)uVar1;
  if (uVar1 == 1) {
    if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
      iVar13 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar13;
    }
    else {
      bVar6 = *(char *)((longlong)param_1 + 0x1f) - 1;
      *(byte *)((longlong)param_1 + 0x1f) = bVar6;
      iVar13 = *(int *)((longlong)param_1 + (ulonglong)bVar6 * 4 + 200);
    }
  }
  else if ((int)param_1[5] < (int)(uint)uVar1) {
    iVar13 = (int)param_1[7] + 1;
    *(uint *)(param_1 + 7) = (int)param_1[7] + uVar10;
  }
  else {
    iVar13 = *(int *)((longlong)param_1 + 0x2c);
    *(uint *)((longlong)param_1 + 0x2c) = iVar13 + (uint)uVar1;
    *(uint *)(param_1 + 5) = (int)param_1[5] - uVar10;
  }
  if (((param_7 == 0) || (iVar13 != param_8)) || (*(longlong *)(param_7 + 0x48) != 0)) {
    param_7 = 0;
  }
  if (uVar10 != 0) {
    lVar9 = 8;
    uVar12 = 0;
    do {
      if (param_7 == 0) {
        sVar7 = *(short *)(*(longlong *)(param_2 + 8) + uVar12 * 2);
        if (sVar7 == -2) goto LAB_14008b8d7;
LAB_14008b90a:
        FUN_14007ac70((longlong *)param_1[2],*(longlong *)(param_2 + 0x18),param_3,(int)sVar7,
                      iVar13 + (int)uVar12);
LAB_14008b929:
        if (((-1 < *(short *)(*(longlong *)(param_2 + 8) + uVar12 * 2)) &&
            (lVar11 = (longlong)(int)plVar4[0x13], 0 < lVar11)) &&
           ((*(char *)(plVar4[0x12] + -0x18 + lVar11 * 0x18) == 'U' &&
            (*(char *)(*plVar4 + 99) == '\0')))) {
          lVar11 = plVar4[0x12] + lVar11 * 0x18;
          FUN_14002fc30(*plVar4,(int)*(char *)(lVar11 + -0x17),*(longlong **)(lVar11 + -8));
          *(undefined8 *)(lVar11 + -8) = 0;
          *(undefined2 *)(lVar11 + -0x18) = 0xb3;
        }
      }
      else {
        sVar2 = *(short *)(*(longlong *)(param_7 + 8) + uVar12 * 2);
        sVar7 = *(short *)(*(longlong *)(param_2 + 8) + uVar12 * 2);
        if ((sVar2 == -2) || (sVar2 != sVar7)) {
          if (sVar7 != -2) goto LAB_14008b90a;
LAB_14008b8d7:
          *(int *)(param_1 + 8) = param_3 + 1;
          FUN_14007ab60((longlong *)param_1,*(char **)(*(longlong *)(param_2 + 0x50) + lVar9),
                        iVar13 + (int)uVar12);
          *(undefined4 *)(param_1 + 8) = 0;
          goto LAB_14008b929;
        }
      }
      uVar12 = uVar12 + 1;
      lVar9 = lVar9 + 0x20;
    } while (uVar1 != uVar12);
  }
  uVar10 = (uint)uVar1;
  if (param_4 != 0) {
    iVar3 = (int)plVar4[0x13];
    lVar9 = (longlong)iVar3;
    if (iVar3 < *(int *)((longlong)plVar4 + 0x9c)) {
      *(int *)(plVar4 + 0x13) = iVar3 + 1;
      lVar11 = plVar4[0x12];
      *(undefined4 *)(lVar11 + lVar9 * 0x18) = 0x5f;
      *(int *)(lVar11 + 4 + lVar9 * 0x18) = iVar13;
      *(uint *)(lVar11 + 8 + lVar9 * 0x18) = uVar10;
      *(int *)(lVar11 + 0xc + lVar9 * 0x18) = param_4;
      *(undefined8 *)(lVar11 + 0x10 + lVar9 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar4,0x5f,iVar13,uVar10,param_4);
    }
  }
  if (uVar10 == 1) {
    if (iVar13 != 0) {
      bVar6 = *(byte *)((longlong)param_1 + 0x1f);
      if ((ulonglong)bVar6 < 8) {
        *(byte *)((longlong)param_1 + 0x1f) = bVar6 + 1;
        *(int *)((longlong)param_1 + (ulonglong)bVar6 * 4 + 200) = iVar13;
      }
    }
  }
  else if ((int)param_1[5] < (int)uVar10) {
    *(uint *)(param_1 + 5) = uVar10;
    *(int *)((longlong)param_1 + 0x2c) = iVar13;
  }
  return iVar13;
}

