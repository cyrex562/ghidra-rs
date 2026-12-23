
void FUN_14005e0f0(longlong *param_1,uint *param_2,undefined8 *param_3,uint *param_4,
                  undefined2 param_5)

{
  undefined1 (*pauVar1) [16];
  short sVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  undefined8 uVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  longlong lVar11;
  undefined1 (*pauVar12) [16];
  undefined1 (*pauVar13) [16];
  longlong lVar14;
  longlong *plVar15;
  int iVar16;
  byte bVar17;
  uint uVar18;
  ulonglong uVar19;
  undefined8 *puVar20;
  longlong lVar21;
  ulonglong uVar22;
  
  lVar3 = *param_1;
  lVar4 = param_1[0x27];
  if ((lVar4 == 0) || (*(char *)((longlong)param_1 + 0x10c) == '\x01')) goto LAB_14005e126;
  if (param_2 != (uint *)0x0) {
    uVar18 = *param_2;
    if ((param_4 == (uint *)0x0) || (*param_4 == uVar18)) goto LAB_14005e1ae;
    FUN_1400117e0(param_1);
    goto LAB_14005e12b;
  }
  if (0 < *(short *)(lVar4 + 0x36)) {
    uVar18 = 1;
    if ((param_4 != (uint *)0x0) && (*param_4 != 1)) {
      FUN_1400117e0(param_1);
      goto LAB_14005e138;
    }
LAB_14005e1ae:
    lVar21 = (longlong)(int)uVar18;
    uVar19 = lVar21 * 0x10 + (ulonglong)*(uint *)(param_3 + 1) + 0x41;
    if ((param_4 != (uint *)0x0) && (uVar10 = *param_4, 0 < (longlong)(int)uVar10)) {
      lVar14 = 0;
      do {
        lVar11 = *(longlong *)((longlong)param_4 + lVar14 + 0x10);
        if (lVar11 == 0) {
          lVar11 = 1;
        }
        else {
          uVar9 = FUN_1400d1d60(lVar11);
          lVar11 = (ulonglong)(uVar9 & 0x3fffffff) + 1;
        }
        uVar19 = uVar19 + lVar11;
        lVar14 = lVar14 + 0x20;
      } while ((longlong)(int)uVar10 * 0x20 != lVar14);
    }
    if (lVar3 == 0) {
      pauVar12 = (undefined1 (*) [16])FUN_140002c10(uVar19);
    }
    else {
      pauVar12 = (undefined1 (*) [16])FUN_14001cfd0(lVar3,uVar19);
    }
    if (pauVar12 != (undefined1 (*) [16])0x0) {
      FUN_1400d1de0(pauVar12,0,uVar19);
      *(longlong *)*pauVar12 = lVar4;
      *(undefined8 *)(*pauVar12 + 8) = *(undefined8 *)(lVar4 + 0x48);
      pauVar13 = pauVar12 + lVar21 + 4;
      *(undefined1 (**) [16])pauVar12[1] = pauVar13;
      if ((3 < *(byte *)((longlong)param_1 + 0x10c)) || (*(byte *)((longlong)param_1 + 0x10c) == 2))
      {
        if (*param_1 == 0) {
          puVar20 = (undefined8 *)FUN_140002c10(0x20);
        }
        else {
          puVar20 = FUN_14001cfd0(*param_1,0x20);
        }
        if (puVar20 != (undefined8 *)0x0) {
          puVar20[1] = 0;
          puVar20[2] = 0;
          puVar20[3] = 0;
          *puVar20 = pauVar13;
          uVar7 = param_3[1];
          puVar20[1] = *param_3;
          puVar20[2] = uVar7;
          puVar20[3] = param_1[0x31];
          param_1[0x31] = (longlong)puVar20;
        }
      }
      FUN_1400d2d90((undefined8 *)pauVar13,(undefined8 *)*param_3,(ulonglong)*(uint *)(param_3 + 1))
      ;
      (*pauVar13)[*(uint *)(param_3 + 1)] = 0;
      bVar17 = (*pauVar13)[0];
      if ((char)(&DAT_1400fd560)[bVar17] < '\0') {
        bVar8 = 0x5d;
        if (bVar17 != 0x5b) {
          bVar8 = bVar17;
        }
        iVar16 = 1;
        uVar19 = 0;
        do {
          bVar17 = (*pauVar13)[iVar16];
          if ((*pauVar13)[iVar16] == bVar8) {
            if (pauVar12[lVar21 + 4][(longlong)iVar16 + 1] != bVar8) goto LAB_14005e2fb;
            iVar16 = iVar16 + 1;
            bVar17 = bVar8;
          }
          (*pauVar13)[uVar19] = bVar17;
          uVar19 = uVar19 + 1;
          iVar16 = iVar16 + 1;
        } while( true );
      }
      goto LAB_14005e302;
    }
    goto LAB_14005e126;
  }
LAB_14005e133:
  if (param_4 == (uint *)0x0) {
    return;
  }
LAB_14005e138:
  FUN_140055d40(lVar3,(int *)param_4);
  return;
LAB_14005e2fb:
  (*pauVar13)[uVar19 & 0xffffffff] = 0;
LAB_14005e302:
  pauVar1 = pauVar12 + 4;
  iVar16 = *(int *)(param_3 + 1);
  *(uint *)(pauVar12[2] + 8) = uVar18;
  if (param_2 == (uint *)0x0) {
    *(int *)*pauVar1 = *(short *)(lVar4 + 0x36) + -1;
LAB_14005e420:
    if (0 < (int)uVar18 && param_4 != (uint *)0x0) {
      puVar20 = (undefined8 *)(*pauVar13 + (iVar16 + 1));
      uVar19 = 0;
      do {
        puVar5 = *(undefined8 **)(param_4 + uVar19 * 8 + 4);
        if (puVar5 == (undefined8 *)0x0) {
          uVar22 = 0;
        }
        else {
          uVar10 = FUN_1400d1d60((longlong)puVar5);
          uVar22 = (ulonglong)(uVar10 & 0x3fffffff);
        }
        *(undefined8 **)(pauVar12[uVar19 + 4] + 8) = puVar20;
        if (1 < *(byte *)((longlong)param_1 + 0x10c)) {
          for (puVar6 = (undefined8 *)param_1[0x31]; puVar6 != (undefined8 *)0x0;
              puVar6 = (undefined8 *)puVar6[3]) {
            if ((undefined8 *)*puVar6 == puVar5) {
              *puVar6 = puVar20;
              break;
            }
          }
        }
        FUN_1400d2d90(puVar20,puVar5,uVar22);
        *(undefined1 *)((longlong)puVar20 + uVar22) = 0;
        puVar20 = (undefined8 *)((longlong)puVar20 + uVar22 + 1);
        uVar19 = uVar19 + 1;
      } while (uVar19 != uVar18);
    }
  }
  else if (0 < (int)uVar18) {
    sVar2 = *(short *)(lVar4 + 0x36);
    uVar19 = 0;
LAB_14005e361:
    if (0 < sVar2) {
      lVar21 = *(longlong *)(param_2 + uVar19 * 8 + 4);
      lVar14 = 0;
LAB_14005e380:
      lVar11 = 0;
      do {
        bVar17 = *(byte *)(*(longlong *)(*(longlong *)(lVar4 + 8) + lVar14 * 0x18) + lVar11);
        bVar8 = *(byte *)(lVar21 + lVar11);
        if (bVar17 == bVar8) {
          if ((ulonglong)bVar17 == 0) {
            *(int *)pauVar1[uVar19] = (int)lVar14;
            if ((*(byte *)((longlong)param_1 + 0x10c) < 2) ||
               (plVar15 = (longlong *)param_1[0x31], plVar15 == (longlong *)0x0))
            goto LAB_14005e350;
            goto LAB_14005e400;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar17] != (&DAT_1400fd2b0)[bVar8]) goto LAB_14005e3c0;
        lVar11 = lVar11 + 1;
      } while( true );
    }
LAB_14005e5ea:
    FUN_1400117e0(param_1);
    if (lVar3 != 0) goto LAB_14005e615;
    goto LAB_14005e652;
  }
  pauVar12[2][0xc] = 0;
  *(undefined2 *)(pauVar12[2] + 0xd) = param_5;
  pauVar13 = (undefined1 (*) [16])
             FUN_14004e370((uint *)(*(longlong *)(lVar4 + 0x60) + 0x50),*(byte **)pauVar12[1],
                           (longlong)pauVar12);
  if (pauVar13 == pauVar12) {
    if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xe4)) {
        *(undefined4 *)(lVar3 + 0x198) = 1;
      }
      *(int *)(lVar3 + 0x1a0) = *(int *)(lVar3 + 0x1a0) + 1;
      *(undefined2 *)(lVar3 + 0x1a4) = 0;
      if (*(longlong *)(lVar3 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(lVar3 + 0x160) + 0x18) = 7;
      }
    }
LAB_14005e615:
    if (*(longlong *)(lVar3 + 0x300) == 0) {
      if (pauVar12 < *(undefined1 (**) [16])(lVar3 + 0x1f0)) {
        if (pauVar12 < *(undefined1 (**) [16])(lVar3 + 0x1e0)) {
          if (pauVar12 < *(undefined1 (**) [16])(lVar3 + 0x1e8)) goto LAB_14005e652;
          *(undefined8 *)*pauVar12 = *(undefined8 *)(lVar3 + 0x1c8);
          *(undefined1 (**) [16])(lVar3 + 0x1c8) = pauVar12;
        }
        else {
          *(undefined8 *)*pauVar12 = *(undefined8 *)(lVar3 + 0x1d8);
          *(undefined1 (**) [16])(lVar3 + 0x1d8) = pauVar12;
        }
      }
      else {
LAB_14005e652:
        if (DAT_14011ca28 != 0) {
          iVar16 = (*DAT_14011ca60)(pauVar12);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar16;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pauVar12);
      }
    }
    else {
      FUN_14001cf80(lVar3,(ulonglong)pauVar12);
    }
  }
  else {
    if (pauVar13 != (undefined1 (*) [16])0x0) {
      *(undefined1 (**) [16])(pauVar12[1] + 8) = pauVar13;
      *(undefined1 (**) [16])pauVar13[2] = pauVar12;
    }
    *(undefined1 (**) [16])(lVar4 + 0x48) = pauVar12;
  }
LAB_14005e126:
  if (param_2 != (uint *)0x0) {
LAB_14005e12b:
    FUN_140055d40(lVar3,(int *)param_2);
  }
  goto LAB_14005e133;
LAB_14005e3c0:
  lVar14 = lVar14 + 1;
  if (lVar14 == sVar2) goto LAB_14005e5ea;
  goto LAB_14005e380;
  while (plVar15 = (longlong *)plVar15[3], plVar15 != (longlong *)0x0) {
LAB_14005e400:
    if (*plVar15 == lVar21) {
      *plVar15 = (longlong)(pauVar1 + uVar19);
      break;
    }
  }
LAB_14005e350:
  uVar19 = uVar19 + 1;
  if (uVar19 == uVar18) goto LAB_14005e420;
  goto LAB_14005e361;
}

