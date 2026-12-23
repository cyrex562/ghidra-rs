
void FUN_1400b33e0(longlong *param_1,undefined8 *param_2,longlong param_3,undefined4 param_4,
                  longlong param_5,int param_6)

{
  byte bVar1;
  byte bVar2;
  byte *pbVar3;
  longlong *plVar4;
  uint uVar5;
  uint *puVar6;
  undefined1 (*pauVar7) [16];
  longlong *plVar8;
  undefined1 (*pauVar9) [16];
  int iVar10;
  byte *pbVar11;
  longlong lVar12;
  uint *puVar13;
  longlong lVar14;
  longlong *plVar15;
  longlong lVar16;
  ushort uVar17;
  
  if ((*(byte *)(*param_1 + 0x31) & 0x40) != 0) {
    pbVar3 = (byte *)*param_2;
    lVar12 = param_2[0xc];
    puVar13 = (uint *)(lVar12 + 0x50);
    if (*(longlong *)(lVar12 + 0x60) == 0) {
      puVar6 = (uint *)(lVar12 + 0x54);
    }
    else {
      bVar1 = *pbVar3;
      if (bVar1 == 0) {
        uVar5 = 0;
      }
      else {
        uVar5 = 0;
        pbVar11 = pbVar3;
        do {
          pbVar11 = pbVar11 + 1;
          uVar5 = ((byte)(&DAT_1400fd2b0)[bVar1] + uVar5) * -0x61c8864f;
          bVar1 = *pbVar11;
        } while (bVar1 != 0);
      }
      puVar13 = (uint *)(*(longlong *)(lVar12 + 0x60) +
                        ((ulonglong)uVar5 % (ulonglong)*puVar13) * 0x10);
      puVar6 = puVar13;
    }
    uVar5 = *puVar6;
    puVar6 = (uint *)&DAT_14011eb38;
    if (uVar5 != 0) {
      puVar13 = puVar13 + 2;
LAB_1400b3495:
      puVar13 = *(uint **)puVar13;
      uVar5 = uVar5 - 1;
      lVar12 = 0;
      do {
        bVar1 = *(byte *)(*(longlong *)(puVar13 + 6) + lVar12);
        if (bVar1 == pbVar3[lVar12]) {
          if ((ulonglong)bVar1 == 0) {
            puVar6 = puVar13;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[pbVar3[lVar12]]) goto LAB_1400b34e0;
        lVar12 = lVar12 + 1;
      } while( true );
    }
LAB_1400b34e9:
    for (plVar4 = *(longlong **)(puVar6 + 4); plVar4 != (longlong *)0x0;
        plVar4 = (longlong *)plVar4[3]) {
      if (param_5 == 0) {
LAB_1400b35f0:
        pauVar7 = FUN_1400b75d0(param_1,(longlong)param_2,plVar4,param_3);
        if (pauVar7 != (undefined1 (*) [16])0x0) {
          plVar15 = (longlong *)param_1[2];
          if (plVar15 == (longlong *)0x0) {
            if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
              *(undefined1 *)((longlong)param_1 + 0x23) = 1;
            }
            plVar15 = FUN_1400119b0(param_1);
          }
          plVar8 = (longlong *)param_1[0x14];
          if ((longlong *)param_1[0x14] == (longlong *)0x0) {
            plVar8 = param_1;
          }
          for (pauVar9 = (undefined1 (*) [16])plVar8[0x2e]; pauVar9 != (undefined1 (*) [16])0x0;
              pauVar9 = *(undefined1 (**) [16])(*pauVar9 + 8)) {
            if ((*(undefined1 (**) [16])*pauVar9 == pauVar7) && (*(int *)(pauVar9[1] + 8) == 2))
            goto LAB_1400b369d;
          }
          pauVar9 = FUN_1400b3730(param_1,(longlong *)pauVar7,(undefined *)param_2,(ulonglong *)0x2)
          ;
          if (pauVar9 != (undefined1 (*) [16])0x0) {
LAB_1400b369d:
            if (*(longlong *)*pauVar7 == 0) {
              uVar17 = 0;
            }
            else {
              uVar17 = (ushort)((*(byte *)(*param_1 + 0x31) & 0x20) == 0);
            }
            iVar10 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar10;
            FUN_140073cc0(plVar15,0x2f,param_4,0,iVar10,*(longlong **)pauVar9[1],0xfffffffc);
            if (0 < (longlong)(int)plVar15[0x13]) {
              *(ushort *)(plVar15[0x12] + -0x16 + (longlong)(int)plVar15[0x13] * 0x18) = uVar17;
            }
          }
        }
      }
      else if (0 < (longlong)(int)plVar4[5]) {
        lVar12 = 0;
        do {
          if (0 < *(short *)((longlong)param_2 + 0x36)) {
            lVar14 = 0;
            do {
              if ((-1 < *(int *)(param_5 + lVar14 * 4)) ||
                 ((param_6 != 0 && (lVar14 == *(short *)((longlong)param_2 + 0x34))))) {
                plVar15 = (longlong *)(lVar14 * 0x18 + param_2[1]);
                if (plVar4[lVar12 * 2 + 9] != 0) {
                  lVar16 = 0;
                  do {
                    bVar1 = *(byte *)(*plVar15 + lVar16);
                    bVar2 = *(byte *)(plVar4[lVar12 * 2 + 9] + lVar16);
                    if (bVar1 == bVar2) {
                      if ((ulonglong)bVar1 == 0) goto LAB_1400b35f0;
                    }
                    else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) goto LAB_1400b355b;
                    lVar16 = lVar16 + 1;
                  } while( true );
                }
                if ((*(byte *)((longlong)plVar15 + 0x12) & 1) != 0) goto LAB_1400b35f0;
              }
LAB_1400b355b:
              lVar14 = lVar14 + 1;
            } while (lVar14 != *(short *)((longlong)param_2 + 0x36));
          }
          lVar12 = lVar12 + 1;
        } while (lVar12 != (int)plVar4[5]);
      }
    }
  }
  return;
LAB_1400b34e0:
  if (uVar5 == 0) goto LAB_1400b34e9;
  goto LAB_1400b3495;
}

