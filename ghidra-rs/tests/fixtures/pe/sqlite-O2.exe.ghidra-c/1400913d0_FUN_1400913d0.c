
void FUN_1400913d0(ulonglong *param_1,longlong param_2,undefined4 param_3)

{
  undefined8 *puVar1;
  int iVar2;
  byte *pbVar3;
  short sVar4;
  uint uVar5;
  uint uVar6;
  longlong *plVar7;
  undefined8 uVar8;
  longlong lVar9;
  ulonglong uVar10;
  short sVar11;
  longlong lVar12;
  undefined1 uVar13;
  char cVar14;
  ulonglong uVar15;
  uint uVar16;
  ulonglong uVar17;
  longlong lVar18;
  int iVar19;
  bool bVar20;
  uint local_44;
  
  lVar18 = *(longlong *)(param_2 + 0x60);
  if (lVar18 == 0 || *(int *)(param_2 + 8) != 0) {
    return;
  }
  uVar16 = (int)param_1[7] + 1;
  *(uint *)(param_1 + 7) = uVar16;
  *(uint *)(param_2 + 8) = uVar16;
  plVar7 = (longlong *)param_1[2];
  if (plVar7 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar7 = FUN_1400119b0((longlong *)param_1);
  }
  uVar8 = FUN_140089ee0(*(char **)(lVar18 + 0x10),(int *)&local_44);
  if ((int)uVar8 == 0) {
    if (param_1[2] != 0) {
      pbVar3 = *(byte **)(lVar18 + 0x10);
      uVar10 = FUN_140074a40(param_1,pbVar3,(ulonglong)uVar16);
      uVar5 = (uint)uVar10;
      if (uVar5 != uVar16) {
        if ((pbVar3 == (byte *)0x0) || (uVar13 = 0x4e, (pbVar3[6] & 0x20) == 0)) {
          uVar13 = 0x4f;
        }
        uVar10 = param_1[2];
        iVar19 = *(int *)(uVar10 + 0x98);
        lVar9 = (longlong)iVar19;
        if (iVar19 < *(int *)(uVar10 + 0x9c)) {
          *(int *)(uVar10 + 0x98) = iVar19 + 1;
          lVar12 = *(longlong *)(uVar10 + 0x90);
          *(undefined1 *)(lVar12 + lVar9 * 0x18) = uVar13;
          *(undefined2 *)(lVar12 + 2 + lVar9 * 0x18) = 0;
          *(uint *)(lVar12 + 4 + lVar9 * 0x18) = uVar5;
          *(uint *)(lVar12 + 8 + lVar9 * 0x18) = uVar16;
          *(undefined4 *)(lVar12 + 0xc + lVar9 * 0x18) = 0;
          *(undefined8 *)(lVar12 + 0x10 + lVar9 * 0x18) = 0;
          *(undefined1 *)(lVar12 + 1 + lVar9 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(uVar10,uVar13,uVar5,uVar16,0);
        }
      }
    }
    iVar19 = (int)plVar7[0x13];
    lVar9 = (longlong)iVar19;
    if (iVar19 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar19 + 1;
      lVar12 = plVar7[0x12];
      *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0xf;
      *(uint *)(lVar12 + 4 + lVar9 * 0x18) = uVar16;
      puVar1 = (undefined8 *)(lVar12 + 8 + lVar9 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0xf,uVar16,0,0);
    }
    iVar19 = (int)plVar7[0x13];
    lVar9 = (longlong)iVar19;
    if (*(int *)((longlong)plVar7 + 0x9c) <= iVar19) {
      uVar13 = 0x14;
      uVar5 = uVar16;
LAB_140091797:
      FUN_1400535b0((longlong)plVar7,uVar13,uVar5,param_3,0);
      goto LAB_1400917e1;
    }
    *(int *)(plVar7 + 0x13) = iVar19 + 1;
    lVar12 = plVar7[0x12];
    *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x14;
    *(uint *)(lVar12 + 4 + lVar9 * 0x18) = uVar16;
  }
  else {
    uVar10 = (ulonglong)local_44;
    iVar19 = (int)plVar7[0x13];
    lVar9 = (longlong)iVar19;
    if (iVar19 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar19 + 1;
      lVar12 = plVar7[0x12];
      *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x46;
      *(uint *)(lVar12 + 4 + lVar9 * 0x18) = local_44;
      *(uint *)(lVar12 + 8 + lVar9 * 0x18) = uVar16;
      *(undefined4 *)(lVar12 + 0xc + lVar9 * 0x18) = 0;
      *(undefined8 *)(lVar12 + 0x10 + lVar9 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x46,local_44,uVar16,0);
    }
    if (local_44 != 0) {
      if ((int)local_44 < 0) goto LAB_1400917e1;
      sVar4 = *(short *)(param_2 + 2);
      if (local_44 < 8) {
        if (local_44 != 1) {
          sVar11 = 0x1e;
          uVar15 = uVar10;
          do {
            sVar11 = sVar11 + -10;
            bVar20 = uVar15 < 4;
            uVar15 = uVar15 * 2;
          } while (bVar20);
          if (sVar4 <= (short)(sVar11 + *(short *)(&DAT_1400ff670 +
                                                  (ulonglong)((uint)uVar15 & 6) * 2)))
          goto LAB_1400917e1;
          sVar4 = 0x28;
          do {
            sVar4 = sVar4 + -10;
            bVar20 = uVar10 < 4;
            uVar10 = uVar10 * 2;
          } while (bVar20);
          goto LAB_1400917c4;
        }
        if (sVar4 < 1) goto LAB_1400917e1;
        sVar4 = 0;
      }
      else {
        sVar11 = 0x28;
        uVar15 = uVar10;
        if (0xff < local_44) {
          sVar11 = 0x28;
          uVar17 = uVar10;
          do {
            sVar11 = sVar11 + 0x28;
            uVar15 = uVar17 >> 4;
            bVar20 = 0xfff < uVar17;
            uVar17 = uVar15;
          } while (bVar20);
        }
        if (0xf < uVar15) {
          uVar17 = uVar15;
          do {
            sVar11 = sVar11 + 10;
            uVar15 = uVar17 >> 1;
            bVar20 = 0x1f < uVar17;
            uVar17 = uVar15;
          } while (bVar20);
        }
        if (sVar4 <= (short)(sVar11 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar15 & 7) * 2)
                            + -10)) goto LAB_1400917e1;
        sVar4 = 0x28;
        if (0xff < local_44) {
          sVar4 = 0x28;
          uVar15 = uVar10;
          do {
            sVar4 = sVar4 + 0x28;
            uVar10 = uVar15 >> 4;
            bVar20 = 0xfff < uVar15;
            uVar15 = uVar10;
          } while (bVar20);
        }
        if (0xf < uVar10) {
          uVar15 = uVar10;
          do {
            sVar4 = sVar4 + 10;
            uVar10 = uVar15 >> 1;
            bVar20 = 0x1f < uVar15;
            uVar15 = uVar10;
          } while (bVar20);
        }
LAB_1400917c4:
        sVar4 = sVar4 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar10 & 7) * 2) + -10;
      }
      *(short *)(param_2 + 2) = sVar4;
      *(byte *)(param_2 + 5) = *(byte *)(param_2 + 5) | 0x40;
      goto LAB_1400917e1;
    }
    iVar19 = (int)plVar7[0x13];
    lVar9 = (longlong)iVar19;
    if (*(int *)((longlong)plVar7 + 0x9c) <= iVar19) {
      uVar13 = 0xb;
      uVar5 = 0;
      goto LAB_140091797;
    }
    *(int *)(plVar7 + 0x13) = iVar19 + 1;
    lVar12 = plVar7[0x12];
    *(undefined8 *)(lVar12 + lVar9 * 0x18) = 0xb;
  }
  *(undefined4 *)(lVar12 + 8 + lVar9 * 0x18) = param_3;
  *(undefined4 *)(lVar12 + 0xc + lVar9 * 0x18) = 0;
  *(undefined8 *)(lVar12 + 0x10 + lVar9 * 0x18) = 0;
LAB_1400917e1:
  pbVar3 = *(byte **)(lVar18 + 0x18);
  if (pbVar3 != (byte *)0x0) {
    uVar10 = param_1[7];
    uVar5 = (int)uVar10 + 1;
    *(uint *)(param_2 + 0xc) = uVar5;
    iVar19 = (int)uVar10 + 2;
    *(int *)(param_1 + 7) = iVar19;
    if (param_1[2] != 0) {
      uVar10 = FUN_140074a40(param_1,pbVar3,(ulonglong)uVar5);
      uVar6 = (uint)uVar10;
      if (uVar6 != uVar5) {
        cVar14 = ((pbVar3[6] & 0x20) == 0) + 'N';
        uVar10 = param_1[2];
        iVar2 = *(int *)(uVar10 + 0x98);
        lVar18 = (longlong)iVar2;
        if (iVar2 < *(int *)(uVar10 + 0x9c)) {
          *(int *)(uVar10 + 0x98) = iVar2 + 1;
          lVar9 = *(longlong *)(uVar10 + 0x90);
          *(char *)(lVar9 + lVar18 * 0x18) = cVar14;
          *(undefined2 *)(lVar9 + 2 + lVar18 * 0x18) = 0;
          *(uint *)(lVar9 + 4 + lVar18 * 0x18) = uVar6;
          *(uint *)(lVar9 + 8 + lVar18 * 0x18) = uVar5;
          *(undefined4 *)(lVar9 + 0xc + lVar18 * 0x18) = 0;
          *(undefined8 *)(lVar9 + 0x10 + lVar18 * 0x18) = 0;
          *(undefined1 *)(lVar9 + 1 + lVar18 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(uVar10,cVar14,uVar6,uVar5,0);
        }
      }
    }
    iVar2 = (int)plVar7[0x13];
    lVar18 = (longlong)iVar2;
    if (iVar2 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar2 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar18 * 0x18) = 0xf;
      *(uint *)(lVar9 + 4 + lVar18 * 0x18) = uVar5;
      puVar1 = (undefined8 *)(lVar9 + 8 + lVar18 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0xf,uVar5,0,0);
    }
    iVar2 = (int)plVar7[0x13];
    lVar18 = (longlong)iVar2;
    if (iVar2 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar2 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar18 * 0x18) = 0x9e;
      *(uint *)(lVar9 + 4 + lVar18 * 0x18) = uVar16;
      *(int *)(lVar9 + 8 + lVar18 * 0x18) = iVar19;
      *(uint *)(lVar9 + 0xc + lVar18 * 0x18) = uVar5;
      *(undefined8 *)(lVar9 + 0x10 + lVar18 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x9e,uVar16,iVar19,uVar5);
    }
  }
  return;
}

