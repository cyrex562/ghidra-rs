
void FUN_140050d10(undefined8 *param_1,int param_2,uint param_3,uint *param_4)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint *puVar5;
  longlong lVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  undefined8 uVar11;
  longlong *plVar12;
  ulonglong uVar13;
  uint uVar14;
  double dVar15;
  char *pcVar16;
  uint uVar17;
  undefined8 *local_60;
  uint local_58;
  int local_54;
  int local_50;
  uint local_4c;
  uint local_48;
  char local_41;
  
  local_54 = *(int *)(param_1 + 4);
  local_4c = (uint)param_4;
  uVar17 = local_4c;
  if (param_3 != 0) {
    uVar13 = (ulonglong)param_4 & 0xffffffff;
    local_50 = param_2;
    do {
      uVar14 = (uint)uVar13;
      dVar15 = (double)(ulonglong)param_3;
      uVar17 = uVar14;
      if (*(int *)((longlong)param_1 + 0x1c) == 0) break;
      if (*(uint *)(param_1 + 3) <= param_3 - 1) {
        pcVar16 = "invalid page number %d";
LAB_140051156:
        FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])pcVar16,dVar15,param_4);
        break;
      }
      bVar1 = *(byte *)(param_1[2] + (ulonglong)(param_3 >> 3));
      param_4 = (uint *)(ulonglong)(param_3 & 7);
      if ((bVar1 >> (param_3 & 7) & 1) != 0) {
        pcVar16 = "2nd reference to page %d";
        goto LAB_140051156;
      }
      if (*(int *)(param_1[0xc] + 0x198) != 0) break;
      *(byte *)(param_1[2] + (ulonglong)(param_3 >> 3)) = (byte)(1 << ((byte)param_3 & 7)) | bVar1;
      uVar17 = uVar14 - 1;
      param_4 = (uint *)0x0;
      iVar9 = (**(code **)(param_1[1] + 0x108))(param_1[1],dVar15,&local_60);
      if (iVar9 != 0) {
        pcVar16 = "failed to get page %d";
        goto LAB_140051156;
      }
      puVar5 = (uint *)local_60[1];
      if (param_2 == 0) {
        if ((*(char *)((longlong)*param_1 + 0x21) != '\0') && (uVar17 != 0)) {
          uVar14 = *puVar5;
          uVar14 = uVar14 >> 0x18 | (uVar14 & 0xff0000) >> 8 | (uVar14 & 0xff00) << 8 |
                   uVar14 << 0x18;
          param_4 = &local_48;
          uVar11 = FUN_14002d8b0((longlong *)*param_1,uVar14,&local_41,&local_48);
          iVar9 = (int)uVar11;
          if (iVar9 == 0) {
            if ((local_41 != '\x04') || (local_48 != param_3)) {
              param_4 = (uint *)0x4;
              FUN_1400511b0((longlong)param_1,
                            (undefined1 (*) [16])
                            "Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",
                            (double)(ulonglong)uVar14,4);
            }
          }
          else {
            if ((iVar9 == 0xc0a) || (iVar9 == 7)) {
              *(undefined4 *)((longlong)param_1 + 0x24) = 1;
            }
            FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"Failed to read ptrmap key=%d",
                          (double)(ulonglong)uVar14,param_4);
          }
        }
      }
      else {
        uVar8 = puVar5[1];
        bVar1 = *(byte *)((longlong)puVar5 + 5);
        bVar2 = *(byte *)((longlong)puVar5 + 6);
        bVar3 = *(byte *)((longlong)puVar5 + 7);
        plVar12 = (longlong *)*param_1;
        local_58 = uVar17;
        if (*(char *)((longlong)plVar12 + 0x21) != '\0') {
          param_4 = &local_48;
          uVar11 = FUN_14002d8b0(plVar12,param_3,&local_41,&local_48);
          iVar9 = (int)uVar11;
          if (iVar9 == 0) {
            if (local_41 != '\x02' || local_48 != 0) {
              param_4 = (uint *)0x2;
              FUN_1400511b0((longlong)param_1,
                            (undefined1 (*) [16])
                            "Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",dVar15,2);
            }
          }
          else {
            if ((iVar9 == 0xc0a) || (iVar9 == 7)) {
              *(undefined4 *)((longlong)param_1 + 0x24) = 1;
            }
            FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"Failed to read ptrmap key=%d",
                          dVar15,param_4);
          }
          plVar12 = (longlong *)*param_1;
        }
        iVar9 = (uint)(byte)uVar8 * 0x1000000;
        iVar7 = (uint)bVar1 * 0x10000;
        uVar17 = iVar9 + iVar7 | (uint)bVar2 << 8 | (uint)bVar3;
        if ((*(uint *)(plVar12 + 7) >> 2) - 2 < uVar17) {
          FUN_1400511b0((longlong)param_1,
                        (undefined1 (*) [16])"freelist leaf count too big on page %d",dVar15,param_4
                       );
          uVar17 = uVar14 - 2;
        }
        else {
          if (0 < (int)uVar17) {
            uVar13 = 0;
            do {
              bVar1 = *(byte *)((longlong)puVar5 + uVar13 * 4 + 0xb);
              uVar14 = (uint)*(byte *)((longlong)puVar5 + uVar13 * 4 + 10) << 8 |
                       (uint)*(byte *)((longlong)puVar5 + uVar13 * 4 + 9) << 0x10 |
                       (uint)(byte)puVar5[uVar13 + 2] << 0x18 | (uint)bVar1;
              if (*(char *)((longlong)*param_1 + 0x21) != '\0') {
                param_4 = &local_48;
                uVar11 = FUN_14002d8b0((longlong *)*param_1,uVar14,&local_41,&local_48);
                iVar10 = (int)uVar11;
                if (iVar10 == 0) {
                  if (local_41 != '\x02' || local_48 != 0) {
                    param_4 = (uint *)0x2;
                    FUN_1400511b0((longlong)param_1,
                                  (undefined1 (*) [16])
                                  "Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",
                                  (double)(ulonglong)uVar14,2);
                  }
                }
                else {
                  if ((iVar10 == 0xc0a) || (iVar10 == 7)) {
                    *(undefined4 *)((longlong)param_1 + 0x24) = 1;
                  }
                  FUN_1400511b0((longlong)param_1,
                                (undefined1 (*) [16])"Failed to read ptrmap key=%d",
                                (double)(ulonglong)uVar14,param_4);
                }
              }
              if (uVar14 - 1 < *(uint *)(param_1 + 3)) {
                bVar4 = *(byte *)(param_1[2] + (ulonglong)(uVar14 >> 3));
                if ((bVar4 >> (bVar1 & 7) & 1) != 0) {
                  pcVar16 = "2nd reference to page %d";
                  goto LAB_140050f2a;
                }
                param_4 = (uint *)(ulonglong)*(uint *)(param_1[0xc] + 0x198);
                if (*(uint *)(param_1[0xc] + 0x198) == 0) {
                  *(byte *)(param_1[2] + (ulonglong)(uVar14 >> 3)) =
                       (byte)(1 << (bVar1 & 7)) | bVar4;
                }
              }
              else {
                pcVar16 = "invalid page number %d";
LAB_140050f2a:
                FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])pcVar16,
                              (double)(ulonglong)uVar14,param_4);
              }
              uVar13 = uVar13 + 1;
            } while ((uint)CONCAT11(bVar2,bVar3) + iVar9 + iVar7 != uVar13);
          }
          uVar17 = local_58 - uVar17;
        }
        param_2 = local_50;
      }
      uVar13 = (ulonglong)uVar17;
      uVar14 = *puVar5;
      if (local_60 != (undefined8 *)0x0) {
        if ((*(byte *)((longlong)local_60 + 0x34) & 0x20) == 0) {
          FUN_1400208a0(local_60);
        }
        else {
          lVar6 = local_60[5];
          *(int *)(lVar6 + 0x98) = *(int *)(lVar6 + 0x98) + -1;
          local_60[4] = *(undefined8 *)(lVar6 + 0xa8);
          *(undefined8 **)(lVar6 + 0xa8) = local_60;
          param_4 = (uint *)**(undefined8 **)(lVar6 + 0x48);
          (**(code **)(param_4 + 0x24))
                    (*(undefined8 **)(lVar6 + 0x48),
                     (ulonglong)(*(int *)(local_60 + 6) - 1) * *(longlong *)(lVar6 + 0xc0),
                     local_60[1]);
        }
      }
      param_3 = uVar14 >> 0x18 | (uVar14 & 0xff0000) >> 8 | (uVar14 & 0xff00) << 8 | uVar14 << 0x18;
    } while (param_3 != 0);
  }
  if ((uVar17 != 0) && (local_54 == *(int *)(param_1 + 4))) {
    pcVar16 = "size";
    if (param_2 == 0) {
      pcVar16 = "overflow list length";
    }
    FUN_1400511b0((longlong)param_1,(undefined1 (*) [16])"%s is %d but should be %d",(double)pcVar16
                  ,(ulonglong)(local_4c - uVar17));
  }
  return;
}

