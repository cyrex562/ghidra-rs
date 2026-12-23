
uint FUN_1400225b0(longlong param_1)

{
  longlong *plVar1;
  longlong *plVar2;
  undefined8 uVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined4 *puVar7;
  uint uVar8;
  int iVar9;
  longlong lVar10;
  uint uVar11;
  longlong lVar12;
  ulonglong uVar13;
  int iVar14;
  ulonglong uVar15;
  uint *puVar16;
  uint local_44;
  
  plVar1 = *(longlong **)(param_1 + 0x28);
  iVar9 = (int)plVar1[0x10];
  uVar13 = (ulonglong)iVar9;
  if (0 < (longlong)uVar13) {
    uVar5 = *(uint *)(param_1 + 0x30);
    lVar10 = plVar1[0xf];
    puVar7 = (undefined4 *)(lVar10 + 0x58);
    uVar11 = iVar9 + 7;
    uVar15 = 0;
    do {
      if (*(uint *)(lVar10 + 0x18 + uVar15 * 0x38) < uVar5) goto LAB_140022610;
      puVar16 = *(uint **)(uVar15 * 0x38 + lVar10 + 0x10);
      if (*puVar16 <= uVar5 - 1) {
LAB_1400226ad:
        uVar8 = (uint)uVar15;
        if ((int)(uVar8 + 1) < iVar9) {
          if ((~uVar8 + iVar9 & 7) == 0) {
            uVar15 = (uVar15 & 0xffffffff) + 1;
          }
          else {
            lVar12 = 1;
            do {
              *puVar7 = 0;
              lVar12 = lVar12 + 1;
              puVar7 = puVar7 + 0xe;
            } while ((int)lVar12 - (uVar11 & 7) != 1);
            uVar15 = uVar15 + lVar12;
          }
          if (6 < (iVar9 - uVar8) - 2) {
            puVar7 = (undefined4 *)(uVar15 * 0x38 + lVar10 + 0x1a8);
            do {
              puVar7[-0x62] = 0;
              puVar7[-0x54] = 0;
              puVar7[-0x46] = 0;
              puVar7[-0x38] = 0;
              puVar7[-0x2a] = 0;
              puVar7[-0x1c] = 0;
              puVar7[-0xe] = 0;
              *puVar7 = 0;
              puVar7 = puVar7 + 0x70;
              uVar11 = (int)uVar15 + 8;
              uVar15 = (ulonglong)uVar11;
            } while ((int)uVar11 < iVar9);
          }
        }
        iVar9 = DAT_14011ca44;
        if (*(char *)((longlong)plVar1 + 9) == '\x02') goto LAB_14002278e;
        plVar2 = (longlong *)plVar1[0xb];
        if (*plVar2 == 0) {
          if ((*(char *)((longlong)plVar1 + 9) == '\x04') ||
             (*(char *)((longlong)plVar1 + 0x1a) != '\0')) {
            lVar10 = *plVar1;
            plVar2[6] = 0;
            plVar2[7] = 0;
            plVar2[4] = 0;
            plVar2[5] = 0;
            plVar2[2] = 0;
            plVar2[3] = 0;
            iVar14 = 0x3f8;
            iVar9 = -1;
          }
          else {
            lVar10 = *plVar1;
            plVar2[8] = 0;
            plVar2[9] = 0;
            plVar2[6] = 0;
            plVar2[7] = 0;
            plVar2[4] = 0;
            plVar2[5] = 0;
            plVar2[2] = 0;
            plVar2[3] = 0;
            *plVar2 = 0;
            plVar2[1] = 0;
            if (iVar9 == 0) {
              uVar5 = (**(code **)(lVar10 + 0x28))(lVar10,0,plVar2,0x201e,0);
              if (uVar5 != 0) {
                return uVar5;
              }
              goto LAB_140022843;
            }
            iVar14 = 0x3f8;
            if (0 < iVar9) {
              iVar14 = iVar9;
            }
          }
          *(int *)(plVar2 + 1) = iVar14;
          *plVar2 = (longlong)&DAT_1400fe6d0;
          *(int *)((longlong)plVar2 + 0xc) = iVar9;
          *(undefined4 *)(plVar2 + 7) = 0x201e;
          plVar2[9] = 0;
          plVar2[8] = lVar10;
        }
LAB_140022843:
        uVar3 = *(undefined8 *)(param_1 + 8);
        lVar10 = (plVar1[0x18] + 4) * (ulonglong)*(uint *)((longlong)plVar1 + 0x3c);
        uVar5 = *(uint *)(param_1 + 0x30);
        local_44 = uVar5 >> 0x18 | (uVar5 & 0xff0000) >> 8 | (uVar5 & 0xff00) << 8 | uVar5 << 0x18;
        uVar5 = (**(code **)(*(longlong *)plVar1[0xb] + 0x18))
                          ((longlong *)plVar1[0xb],&local_44,4,lVar10);
        if ((uVar5 != 0) ||
           (uVar5 = (**(code **)(*(longlong *)plVar1[0xb] + 0x18))
                              ((longlong *)plVar1[0xb],uVar3,(int)plVar1[0x18],lVar10 + 4),
           uVar5 != 0)) {
          return uVar5;
        }
        uVar5 = *(uint *)(param_1 + 0x30);
        uVar13 = (ulonglong)*(uint *)(plVar1 + 0x10);
LAB_14002278e:
        *(int *)((longlong)plVar1 + 0x3c) = *(int *)((longlong)plVar1 + 0x3c) + 1;
        uVar11 = 0;
        if ((int)uVar13 < 1) {
          return 0;
        }
        lVar10 = 0x18;
        lVar12 = 0;
        do {
          if (uVar5 <= *(uint *)(plVar1[0xf] + lVar10)) {
            uVar8 = FUN_140023c70(*(uint **)(plVar1[0xf] + -8 + lVar10),uVar5);
            uVar11 = uVar11 | uVar8;
            uVar13 = (ulonglong)*(uint *)(plVar1 + 0x10);
          }
          lVar12 = lVar12 + 1;
          lVar10 = lVar10 + 0x38;
        } while (lVar12 < (int)uVar13);
        return uVar11;
      }
      uVar8 = uVar5 - 1;
      while (uVar4 = puVar16[2], uVar4 != 0) {
        uVar6 = (ulonglong)uVar8;
        uVar8 = uVar8 % uVar4;
        puVar16 = *(uint **)(puVar16 + (uVar6 / uVar4) * 2 + 4);
        if (puVar16 == (uint *)0x0) goto LAB_1400226ad;
      }
      if (*puVar16 < 0xf81) {
        if ((*(byte *)((longlong)puVar16 + (ulonglong)(uVar8 >> 3) + 0x10) >> (uVar8 & 7) & 1) == 0)
        goto LAB_1400226ad;
      }
      else {
        uVar6 = (ulonglong)(uVar8 % 0x7c);
        uVar4 = puVar16[uVar6 + 4];
        if (uVar4 == 0) goto LAB_1400226ad;
        while (uVar4 != uVar8 + 1) {
          uVar4 = (int)uVar6 + 1;
          uVar6 = (ulonglong)uVar4;
          if (uVar4 == 0x7c) {
            uVar6 = 0;
          }
          uVar4 = puVar16[uVar6 + 4];
          if (uVar4 == 0) goto LAB_1400226ad;
        }
      }
LAB_140022610:
      uVar15 = uVar15 + 1;
      puVar7 = puVar7 + 0xe;
      uVar11 = (uint)(byte)((char)uVar11 + 7);
    } while (uVar15 != uVar13);
  }
  return 0;
}

