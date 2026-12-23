
int FUN_140026790(longlong *param_1,int param_2,int param_3)

{
  char cVar1;
  uint uVar2;
  undefined *puVar3;
  undefined8 *puVar4;
  code *pcVar5;
  longlong *plVar6;
  longlong lVar7;
  undefined1 (*pauVar8) [16];
  undefined8 *puVar9;
  int iVar10;
  int iVar11;
  undefined8 *puVar12;
  ulonglong uVar13;
  longlong *plVar14;
  longlong lVar15;
  ulonglong uVar16;
  bool bVar17;
  longlong local_40;
  
  if ((*(byte *)((longlong)param_1 + 0x15) < 2) && (*(byte *)((longlong)param_1 + 0x16) < 2)) {
    return 0;
  }
  FUN_140028c50((longlong)param_1);
  puVar12 = (undefined8 *)param_1[10];
  puVar3 = (undefined *)*puVar12;
  iVar10 = 0;
  if (puVar3 != (undefined *)0x0) {
    if (puVar3 == &DAT_1400fe6d0) {
      puVar9 = (undefined8 *)puVar12[2];
      while (puVar9 != (undefined8 *)0x0) {
        puVar4 = (undefined8 *)*puVar9;
        if (DAT_14011ca28 != 0) {
          iVar11 = (*DAT_14011ca60)(puVar9);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar9);
        puVar9 = puVar4;
      }
      *puVar12 = 0;
    }
    else {
      cVar1 = *(char *)((longlong)param_1 + 9);
      if (cVar1 == '\x01') {
LAB_1400268a4:
        bVar17 = true;
        if (param_2 == 0) {
          bVar17 = (char)param_1[2] != '\0';
          lVar15 = param_1[0xc];
        }
        else {
          lVar15 = param_1[0xc];
        }
        if (lVar15 == 0) {
LAB_1400268de:
          iVar10 = 0;
        }
        else {
          lVar15 = param_1[0x19];
          if ((bool)(bVar17 | lVar15 == 0)) {
            iVar10 = (**(code **)(puVar3 + 0x20))(puVar12);
          }
          else {
            iVar10 = (**(code **)(puVar3 + 0x18))(puVar12,&DAT_1400fe7e0,0x1c,0);
          }
          if (iVar10 == 0) {
            iVar10 = 0;
            if (*(char *)((longlong)param_1 + 0xb) == '\0') {
              iVar10 = (**(code **)(*(longlong *)param_1[10] + 0x28))();
            }
            if (((0 < lVar15 && iVar10 == 0) &&
                (iVar10 = (**(code **)(*(longlong *)param_1[10] + 0x30))(), iVar10 == 0)) &&
               (iVar10 = 0, lVar15 < local_40)) {
              iVar10 = (**(code **)(*(longlong *)param_1[10] + 0x20))();
            }
          }
        }
      }
      else {
        if (cVar1 != '\x03') {
          if ((cVar1 == '\x05') || ((char)param_1[1] == '\0')) {
            lVar15 = param_1[2];
            (**(code **)(puVar3 + 8))(puVar12);
            *puVar12 = 0;
            if ((char)lVar15 == '\0') {
              pcVar5 = *(code **)(*param_1 + 0x30);
              if (pcVar5 != (code *)0x0) {
                iVar10 = (*pcVar5)(*param_1,param_1[0x1b],*(undefined1 *)((longlong)param_1 + 0xd));
              }
            }
            goto LAB_14002699e;
          }
          goto LAB_1400268a4;
        }
        if (param_1[0xc] == 0) goto LAB_1400268de;
        iVar10 = (**(code **)(puVar3 + 0x20))(puVar12);
        if (iVar10 == 0) {
          if (*(char *)((longlong)param_1 + 0xc) == '\0') goto LAB_1400268de;
          iVar10 = 0;
          if (*(char *)((longlong)param_1 + 0xe) != '\0') {
            iVar10 = (**(code **)(*(longlong *)param_1[10] + 0x28))();
          }
        }
      }
      param_1[0xc] = 0;
    }
  }
LAB_14002699e:
  FUN_140027dd0(param_1[8]);
  param_1[8] = 0;
  *(undefined4 *)((longlong)param_1 + 0x34) = 0;
  if (iVar10 == 0) {
    if ((*(char *)((longlong)param_1 + 0x13) == '\0') && ((char)param_1[2] != '\0')) {
      if ((param_3 != 0) && (*(longlong *)param_1[9] != 0)) {
        plVar14 = (longlong *)param_1[0x23];
        uVar13 = (ulonglong)*(int *)((longlong)plVar14 + 0x1c);
        if ((longlong)uVar13 < 0) {
          uVar13 = uVar13 * -0x400;
          uVar16 = (longlong)(int)plVar14[5] + (longlong)*(int *)((longlong)plVar14 + 0x24);
          if ((uVar13 | uVar16) >> 0x20 == 0) {
            uVar16 = (uVar13 & 0xffffffff) / (uVar16 & 0xffffffff);
          }
          else {
            uVar16 = (longlong)uVar13 / (longlong)uVar16;
          }
          uVar13 = 1000000000;
          if ((longlong)uVar16 < 1000000000) {
            uVar13 = uVar16;
          }
        }
        uVar16 = 0;
        for (lVar15 = *plVar14; lVar15 != 0; lVar15 = *(longlong *)(lVar15 + 0x38)) {
          uVar16 = uVar16 + 100;
        }
        iVar11 = (int)uVar13;
        if (iVar11 != 0) {
          if ((uVar16 | (longlong)iVar11) >> 0x20 == 0) {
            iVar11 = (int)((uVar16 & 0xffffffff) / (uVar13 & 0xffffffff));
          }
          else {
            iVar11 = (int)((longlong)uVar16 / (longlong)iVar11);
          }
          if (0x18 < iVar11) goto LAB_1400269c8;
        }
      }
      plVar14 = (longlong *)param_1[0x23];
      for (lVar15 = *plVar14; lVar15 != 0; lVar15 = *(longlong *)(lVar15 + 0x38)) {
        *(byte *)(lVar15 + 0x34) = *(byte *)(lVar15 + 0x34) & 0xf3;
      }
      plVar14[2] = plVar14[1];
    }
    else {
LAB_1400269c8:
      plVar14 = (longlong *)param_1[0x23];
      puVar12 = (undefined8 *)*plVar14;
      if (puVar12 != (undefined8 *)0x0) {
        do {
          plVar6 = (longlong *)puVar12[3];
          lVar15 = puVar12[8];
          if ((undefined8 *)plVar6[2] == puVar12) {
            plVar6[2] = lVar15;
          }
          lVar7 = puVar12[7];
          if (lVar7 == 0) {
            plVar6[1] = lVar15;
            if (lVar15 != 0) goto LAB_140026a29;
            *plVar6 = 0;
            *(undefined1 *)((longlong)plVar6 + 0x2d) = 2;
          }
          else {
            *(longlong *)(lVar7 + 0x40) = lVar15;
            if (lVar15 == 0) {
              *plVar6 = lVar7;
            }
            else {
LAB_140026a29:
              *(longlong *)(lVar15 + 0x38) = lVar7;
            }
          }
          *(ushort *)((longlong)puVar12 + 0x34) =
               (ushort)*(undefined4 *)((longlong)puVar12 + 0x34) & 0xfff0 | 1;
          if ((*(short *)((longlong)puVar12 + 0x36) == 0) &&
             (*(char *)((longlong)plVar6 + 0x2c) != '\0')) {
            (*DAT_14011cb10)(plVar6[8],*puVar12,0);
          }
          puVar12 = (undefined8 *)*plVar14;
        } while (puVar12 != (undefined8 *)0x0);
        plVar14 = (longlong *)param_1[0x23];
      }
    }
    FUN_140028b40(plVar14,*(uint *)(param_1 + 4));
  }
  lVar15 = param_1[0x24];
  if (lVar15 == 0) {
    if ((param_3 != 0) && (iVar10 == 0)) {
      uVar2 = *(uint *)(param_1 + 4);
      iVar10 = 0;
      if ((uVar2 < *(uint *)(param_1 + 5)) &&
         ((*(longlong *)param_1[9] != 0 && ((byte)(*(char *)((longlong)param_1 + 0x15) - 4U) < 0xfd)
          ))) {
        uVar13 = param_1[0x18];
        iVar10 = (**(code **)(*(longlong *)param_1[9] + 0x30))();
        if (iVar10 == 0) {
          uVar16 = (ulonglong)(int)uVar13;
          lVar15 = uVar16 * uVar2;
          iVar10 = 0;
          if (local_40 != lVar15) {
            if (lVar15 < local_40) {
              iVar10 = (**(code **)(*(longlong *)param_1[9] + 0x20))((longlong *)param_1[9],lVar15);
LAB_140026d36:
              if (iVar10 != 0) goto LAB_140026ba8;
            }
            else if ((longlong)(local_40 + uVar16) <= lVar15) {
              pauVar8 = (undefined1 (*) [16])param_1[0x22];
              FUN_1400d1de0(pauVar8,0,uVar16);
              iVar10 = (**(code **)(*(longlong *)param_1[9] + 0x18))
                                 ((longlong *)param_1[9],pauVar8,uVar13 & 0xffffffff,lVar15 - uVar16
                                 );
              goto LAB_140026d36;
            }
            *(uint *)(param_1 + 5) = uVar2;
            iVar10 = 0;
          }
        }
      }
    }
  }
  else if (*(char *)(lVar15 + 0x40) != '\0') {
    if (*(char *)(lVar15 + 0x3f) == '\0') {
      (**(code **)(**(longlong **)(lVar15 + 8) + 0x70))(*(longlong **)(lVar15 + 8),0,1,9);
    }
    *(undefined1 *)(lVar15 + 0x40) = 0;
    *(undefined4 *)(lVar15 + 0x7c) = 0;
    *(undefined1 *)(lVar15 + 0x43) = 0;
  }
LAB_140026ba8:
  if ((param_3 != 0) && (iVar10 == 0)) {
    lVar15 = *(longlong *)param_1[9];
    if ((lVar15 == 0) ||
       (iVar10 = (**(code **)(lVar15 + 0x50))((longlong *)param_1[9],0x16,0), iVar10 == 0xc)) {
      iVar10 = 0;
    }
  }
  iVar11 = 0;
  if ((char)param_1[1] != '\0') goto LAB_140026ce8;
  lVar15 = param_1[0x24];
  if (lVar15 != 0) {
    if (*(char *)(lVar15 + 0x3f) == '\0') goto LAB_140026ce8;
    *(undefined1 *)(lVar15 + 0x3f) = 0;
    iVar11 = (**(code **)(**(longlong **)(lVar15 + 8) + 0x70))
                       (*(longlong **)(lVar15 + 8),*(short *)(lVar15 + 0x3c) + 3,1,6);
    if (iVar11 != 0) {
      *(undefined1 *)(lVar15 + 0x3f) = 1;
      iVar11 = 0;
      goto LAB_140026ce8;
    }
    iVar11 = 0;
    if (*(char *)(lVar15 + 0x3f) != '\0') goto LAB_140026ce8;
  }
  lVar15 = *(longlong *)param_1[9];
  iVar11 = 0;
  if (lVar15 != 0) {
    iVar11 = 0;
    if (*(char *)((longlong)param_1 + 0x11) == '\0') {
      iVar11 = (**(code **)(lVar15 + 0x40))((longlong *)param_1[9],1);
    }
    if (*(char *)((longlong)param_1 + 0x16) != '\x05') {
      *(undefined1 *)((longlong)param_1 + 0x16) = 1;
    }
  }
  *(char *)((longlong)param_1 + 0x17) = (char)param_1[2];
LAB_140026ce8:
  *(undefined1 *)((longlong)param_1 + 0x15) = 1;
  *(undefined1 *)(param_1 + 3) = 0;
  if (iVar10 != 0) {
    iVar11 = iVar10;
  }
  return iVar11;
}

