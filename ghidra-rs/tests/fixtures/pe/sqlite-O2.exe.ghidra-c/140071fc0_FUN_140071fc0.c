
void FUN_140071fc0(longlong *param_1,int *param_2)

{
  uint uVar1;
  short sVar2;
  longlong lVar3;
  undefined8 *puVar4;
  char cVar5;
  uint uVar6;
  longlong *plVar7;
  undefined8 *puVar8;
  undefined8 uVar9;
  undefined1 (*pauVar10) [16];
  longlong lVar11;
  longlong lVar12;
  byte *pbVar13;
  undefined8 *puVar14;
  byte bVar15;
  longlong lVar16;
  ulonglong uVar17;
  
  lVar3 = *param_1;
  if (*(char *)(lVar3 + 99) == '\0') {
    if (*(longlong *)(param_2 + 2) == 0) {
      plVar7 = (longlong *)(param_2 + 4);
    }
    else {
      lVar16 = -0x100000000;
      plVar7 = (longlong *)(*(longlong *)(lVar3 + 0x20) + 0x18);
      do {
        lVar16 = lVar16 + 0x100000000;
        lVar11 = *plVar7;
        plVar7 = plVar7 + 4;
      } while (lVar11 != *(longlong *)(param_2 + 2));
      plVar7 = (longlong *)(*(longlong *)(lVar3 + 0x20) + (lVar16 >> 0x1b));
    }
    puVar8 = (undefined8 *)FUN_140011020(param_1,0,*(byte **)(param_2 + 6),*plVar7);
    if (puVar8 != (undefined8 *)0x0) {
      if ((*(char *)((longlong)puVar8 + 0x3f) == '\x02') ||
         (*(char *)((longlong)puVar8 + 0x3f) == '\x01')) {
        FUN_1400117e0(param_1);
      }
      else {
        uVar9 = FUN_1400c4710(param_1,puVar8);
        if ((int)uVar9 == 0) {
          plVar7 = (longlong *)param_1[0x14];
          if ((longlong *)param_1[0x14] == (longlong *)0x0) {
            plVar7 = param_1;
          }
          *(undefined1 *)((longlong)plVar7 + 0x21) = 1;
          if (puVar8[0xc] == 0) {
            lVar16 = -0x8000;
          }
          else {
            lVar16 = -0x100000000;
            plVar7 = (longlong *)(*(longlong *)(lVar3 + 0x20) + 0x18);
            do {
              lVar16 = lVar16 + 0x100000000;
              lVar11 = *plVar7;
              plVar7 = plVar7 + 4;
            } while (lVar11 != puVar8[0xc]);
            lVar16 = lVar16 >> 0x20;
          }
          plVar7 = FUN_14001cfd0(lVar3,0x68);
          if (plVar7 != (longlong *)0x0) {
            plVar7[10] = 0;
            plVar7[0xb] = 0;
            plVar7[8] = 0;
            plVar7[9] = 0;
            plVar7[6] = 0;
            plVar7[7] = 0;
            plVar7[4] = 0;
            plVar7[5] = 0;
            plVar7[2] = 0;
            plVar7[3] = 0;
            *plVar7 = 0;
            plVar7[1] = 0;
            plVar7[0xc] = 0;
            param_1[0x27] = (longlong)plVar7;
            *(undefined4 *)((longlong)plVar7 + 0x2c) = 1;
            sVar2 = *(short *)((longlong)puVar8 + 0x36);
            *(short *)((longlong)plVar7 + 0x36) = sVar2;
            uVar1 = (int)sVar2 - 1;
            uVar6 = (int)sVar2 + 6;
            if (-1 < (int)uVar1) {
              uVar6 = uVar1;
            }
            uVar17 = (ulonglong)(int)((uVar6 >> 3) * 0xc0 + 0xc0);
            pauVar10 = (undefined1 (*) [16])FUN_14001cfd0(lVar3,uVar17);
            if (pauVar10 != (undefined1 (*) [16])0x0) {
              FUN_1400d1de0(pauVar10,0,uVar17);
            }
            plVar7[1] = (longlong)pauVar10;
            lVar11 = FUN_140011980();
            *plVar7 = lVar11;
            if (((undefined8 *)plVar7[1] != (undefined8 *)0x0) && (lVar11 != 0)) {
              FUN_1400d2d90((undefined8 *)plVar7[1],(undefined8 *)puVar8[1],
                            (longlong)*(short *)((longlong)plVar7 + 0x36) * 0x18);
              if (0 < *(short *)((longlong)plVar7 + 0x36)) {
                lVar11 = 0;
                do {
                  puVar14 = (undefined8 *)(plVar7[1] + lVar11 * 0x18);
                  puVar4 = *(undefined8 **)(plVar7[1] + lVar11 * 0x18);
                  if (puVar4 == (undefined8 *)0x0) {
LAB_1400721f3:
                    *puVar14 = 0;
LAB_1400721fa:
                    cVar5 = '\0';
                  }
                  else {
                    lVar12 = FUN_1400d1d60((longlong)puVar4);
                    pbVar13 = (byte *)FUN_14001cfd0(lVar3,lVar12 + 1U);
                    if (pbVar13 == (byte *)0x0) goto LAB_1400721f3;
                    FUN_1400d2d90((undefined8 *)pbVar13,puVar4,lVar12 + 1U);
                    *puVar14 = pbVar13;
                    bVar15 = *pbVar13;
                    if (bVar15 == 0) goto LAB_1400721fa;
                    cVar5 = '\0';
                    do {
                      pbVar13 = pbVar13 + 1;
                      cVar5 = cVar5 + (&DAT_1400fd2b0)[bVar15];
                      bVar15 = *pbVar13;
                    } while (bVar15 != 0);
                  }
                  *(char *)((longlong)puVar14 + 0xe) = cVar5;
                  lVar11 = lVar11 + 1;
                } while (lVar11 < *(short *)((longlong)plVar7 + 0x36));
              }
              puVar14 = FUN_14007f0d0(lVar3,(int *)puVar8[10],0);
              plVar7[10] = (longlong)puVar14;
              plVar7[0xc] = *(longlong *)(*(longlong *)(lVar3 + 0x20) + 0x18 + lVar16 * 0x20);
              *(undefined4 *)(plVar7 + 8) = *(undefined4 *)(puVar8 + 8);
              *(undefined4 *)((longlong)plVar7 + 0x2c) = 1;
            }
          }
        }
      }
    }
  }
  FUN_1400504b0(lVar3,param_2);
  return;
}

