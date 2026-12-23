
char FUN_140030430(longlong *param_1,undefined8 param_2,longlong param_3,longlong *param_4)

{
  uint uVar1;
  ulonglong *puVar2;
  undefined8 *puVar3;
  char *pcVar4;
  ulonglong *puVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  byte bVar9;
  int iVar10;
  uint uVar11;
  undefined8 *puVar12;
  ulonglong uVar13;
  char cVar14;
  int iVar15;
  longlong lVar16;
  longlong *plVar17;
  longlong lVar18;
  bool bVar19;
  
  if (*(int *)((longlong)param_1 + 0x24) != 0x2df20da3) {
    return '\0';
  }
  puVar2 = (ulonglong *)*param_1;
  if (*(char *)((longlong)puVar2 + 99) != '\0') {
    *(undefined4 *)(param_1 + 7) = 7;
  }
  puVar3 = (undefined8 *)param_1[0x21];
  if ((undefined8 *)param_1[0x21] != (undefined8 *)0x0) {
    do {
      puVar12 = puVar3;
      puVar3 = (undefined8 *)puVar12[1];
    } while (puVar3 != (undefined8 *)0x0);
    FUN_140031730(puVar12);
    param_1[0x21] = 0;
    *(undefined4 *)(param_1 + 0x23) = 0;
  }
  lVar18 = param_1[0x10];
  if ((lVar18 != 0) && (iVar10 = *(int *)((longlong)param_1 + 0x2c), 0 < iVar10)) {
    lVar16 = 0;
    do {
      pcVar4 = *(char **)(lVar18 + lVar16 * 8);
      if (pcVar4 != (char *)0x0) {
        FUN_140031940(param_1,pcVar4);
        lVar18 = param_1[0x10];
        *(undefined8 *)(lVar18 + lVar16 * 8) = 0;
        iVar10 = *(int *)((longlong)param_1 + 0x2c);
      }
      lVar16 = lVar16 + 1;
    } while (lVar16 < iVar10);
  }
  if ((longlong *)param_1[0xe] != (longlong *)0x0) {
    FUN_14002f960((longlong *)param_1[0xe],(int)param_1[5]);
  }
LAB_140030508:
  puVar3 = (undefined8 *)param_1[0x22];
  if (puVar3 == (undefined8 *)0x0) goto LAB_14003061d;
  param_1[0x22] = puVar3[1];
  iVar10 = *(int *)(puVar3 + 0xc);
  if (0 < *(int *)((longlong)puVar3 + 100)) {
    lVar18 = 0;
    do {
      FUN_140031940((longlong *)*puVar3,(char *)puVar3[(longlong)iVar10 * 7 + lVar18 + 0xf]);
      lVar18 = lVar18 + 1;
    } while (lVar18 < *(int *)((longlong)puVar3 + 100));
    iVar10 = *(int *)(puVar3 + 0xc);
  }
  FUN_14002f960(puVar3 + 0xf,iVar10);
  param_3 = 0xffffffff;
  param_4 = (longlong *)0x0;
  FUN_140031820(*(longlong *)*puVar3,(int *)(puVar3 + 9),-1,0);
  lVar18 = *(longlong *)*puVar3;
  if (lVar18 != 0) {
    if (*(longlong *)(lVar18 + 0x300) != 0) {
      FUN_14001cf80(lVar18,(ulonglong)puVar3);
      goto LAB_140030508;
    }
    if (*(undefined8 **)(lVar18 + 0x1f0) <= puVar3) goto LAB_1400305c0;
    if (*(undefined8 **)(lVar18 + 0x1e0) <= puVar3) {
      *puVar3 = *(undefined8 *)(lVar18 + 0x1d8);
      *(undefined8 **)(lVar18 + 0x1d8) = puVar3;
      goto LAB_140030508;
    }
    if (*(undefined8 **)(lVar18 + 0x1e8) <= puVar3) {
      *puVar3 = *(undefined8 *)(lVar18 + 0x1c8);
      *(undefined8 **)(lVar18 + 0x1c8) = puVar3;
      goto LAB_140030508;
    }
  }
LAB_1400305c0:
  if (DAT_14011ca28 != 0) {
    iVar10 = (*DAT_14011ca60)(puVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar10;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)();
  goto LAB_140030508;
LAB_14003061d:
  if (param_1[0x25] != 0) {
    param_3 = 0xffffffff;
    param_4 = (longlong *)0x0;
    FUN_140031820(*param_1,(int *)(param_1 + 0x25),-1,0);
  }
  if (*(int *)((longlong)param_1 + 0x34) < 0) goto LAB_140030b2a;
  if ((*(byte *)((longlong)param_1 + 0xd1) & 1) != 0) {
    uVar11 = *(uint *)(param_1 + 0x1b);
    if (uVar11 != 0) {
      uVar1 = *(uint *)(*param_1 + 0x28);
      if (0 < (int)uVar1) {
        lVar18 = *(longlong *)(*param_1 + 0x20);
        if ((uVar11 & 1) != 0) {
          puVar3 = *(undefined8 **)(lVar18 + 8);
          param_3 = 0;
          if (puVar3 != (undefined8 *)0x0) {
            param_4 = (longlong *)*puVar3;
            param_3 = puVar3[1];
            *(longlong **)(param_3 + 8) = param_4;
          }
        }
        if (2 < uVar1) {
          param_3 = 2;
          if (uVar1 != 3) {
            param_4 = (longlong *)((ulonglong)(uVar1 & 0x7ffffffe) - 4);
            plVar17 = (longlong *)(lVar18 + 0x68);
            lVar16 = 2;
            do {
              param_3 = lVar16;
              if (((uVar11 >> ((uint)param_3 & 0x1f) & 1) != 0) &&
                 (puVar3 = (undefined8 *)plVar17[-4], puVar3 != (undefined8 *)0x0)) {
                *(undefined8 *)(puVar3[1] + 8) = *puVar3;
              }
              if (((uVar11 >> ((uint)param_3 + 1 & 0x1f) & 1) != 0) &&
                 (puVar3 = (undefined8 *)*plVar17, puVar3 != (undefined8 *)0x0)) {
                *(undefined8 *)(puVar3[1] + 8) = *puVar3;
              }
              plVar17 = plVar17 + 8;
              lVar16 = param_3 + 2;
            } while ((longlong *)(param_3 + -2) != param_4);
            if ((uVar1 & 1) == 0) goto LAB_140030735;
            param_3 = param_3 + 2;
          }
          if ((uVar11 >> ((uint)param_3 & 0x1f) & 1) != 0) {
            param_3 = param_3 * 0x20;
            puVar3 = *(undefined8 **)(lVar18 + 8 + param_3);
            if (puVar3 != (undefined8 *)0x0) {
              *(undefined8 *)(puVar3[1] + 8) = *puVar3;
            }
          }
        }
      }
    }
LAB_140030735:
    uVar11 = *(uint *)(param_1 + 7);
    bVar6 = false;
    if (uVar11 == 0) {
LAB_1400307d3:
      if (0 < param_1[0xb]) {
        *(undefined4 *)(param_1 + 7) = 0x313;
        *(undefined1 *)((longlong)param_1 + 0xca) = 2;
        FUN_140032430(param_1,"FOREIGN KEY constraint failed");
      }
LAB_1400307fc:
      iVar10 = *(int *)((longlong)puVar2 + 0x21c);
joined_r0x0001400307bb:
      bVar19 = true;
      iVar15 = 0;
      bVar7 = bVar6;
      bVar8 = true;
      if (iVar10 < 1) goto LAB_140030813;
LAB_140030805:
      bVar19 = bVar8;
      bVar6 = bVar7;
      if (puVar2[0x48] != 0) goto LAB_140030813;
LAB_14003089d:
      if ((bVar19) &&
         ((iVar15 = 1, (int)param_1[7] != 0 && (*(char *)((longlong)param_1 + 0xca) != '\x03')))) {
        if (*(char *)((longlong)param_1 + 0xca) == '\x02') {
          iVar15 = 2;
          goto LAB_1400309aa;
        }
        FUN_140030c50((longlong)puVar2,0x204);
        FUN_140030e30((longlong)puVar2);
        *(undefined1 *)((longlong)puVar2 + 0x61) = 1;
        param_1[8] = 0;
        if ((*(byte *)(param_1 + 0x1a) & 0x10) == 0) goto LAB_140030af8;
        uVar13 = 0;
        goto LAB_140030ae5;
      }
LAB_1400309aa:
      if (((*(int *)(*param_1 + 0x2ec) != 0) && ((int)param_1[9] != 0)) &&
         (uVar11 = FUN_140032740(param_1,iVar15,param_3,param_4), uVar11 != 0)) {
        if ((*(uint *)(param_1 + 7) == 0) || ((*(uint *)(param_1 + 7) & 0xff) == 0x13)) {
          *(uint *)(param_1 + 7) = uVar11;
          puVar5 = (ulonglong *)param_1[0x16];
          if (puVar5 != (ulonglong *)0x0) {
            if (puVar2[0x60] == 0) {
              if (puVar5 < (ulonglong *)puVar2[0x3e]) {
                if (puVar5 < (ulonglong *)puVar2[0x3c]) {
                  if (puVar5 < (ulonglong *)puVar2[0x3d]) goto LAB_140030a2e;
                  *puVar5 = puVar2[0x39];
                  puVar2[0x39] = (ulonglong)puVar5;
                }
                else {
                  *puVar5 = puVar2[0x3b];
                  puVar2[0x3b] = (ulonglong)puVar5;
                }
              }
              else {
LAB_140030a2e:
                if (DAT_14011ca28 != 0) {
                  iVar10 = (*DAT_14011ca60)(puVar5);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar10;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(puVar5);
              }
            }
            else {
              FUN_14001cf80((longlong)puVar2,(ulonglong)puVar5);
            }
          }
          param_1[0x16] = 0;
        }
        FUN_140030c50((longlong)puVar2,0x204);
        FUN_140030e30((longlong)puVar2);
        *(undefined1 *)((longlong)puVar2 + 0x61) = 1;
        param_1[8] = 0;
      }
      if ((*(byte *)(param_1 + 0x1a) & 0x10) == 0) goto LAB_140030af8;
      if (iVar15 != 2) goto LAB_140030ae1;
      puVar2[0xf] = 0;
    }
    else {
      bVar9 = (byte)uVar11;
      if ((0xd < bVar9) || ((0x2680U >> (uVar11 & 0x1f) & 1) == 0)) {
        bVar6 = false;
        if (*(char *)((longlong)param_1 + 0xca) == '\x03') goto LAB_1400307d3;
        goto LAB_1400307fc;
      }
      bVar19 = (char)*(uint *)(param_1 + 0x1a) < '\0';
      param_3 = CONCAT71((int7)((ulonglong)param_3 >> 8),bVar19);
      param_4 = (longlong *)CONCAT71((int7)((ulonglong)param_4 >> 8),bVar9 == 9);
      bVar6 = true;
      if (bVar9 == 9 && bVar19) {
        iVar10 = *(int *)((longlong)puVar2 + 0x21c);
        goto joined_r0x0001400307bb;
      }
      if (((bVar9 != 0xd) && ((uVar11 & 0xff) != 7)) || ((*(uint *)(param_1 + 0x1a) & 0x40) == 0)) {
        FUN_140030c50((longlong)puVar2,0x204);
        FUN_140030e30((longlong)puVar2);
        *(undefined1 *)((longlong)puVar2 + 0x61) = 1;
        param_1[8] = 0;
        bVar6 = true;
        if ((int)param_1[7] == 0) goto LAB_1400307d3;
        goto LAB_1400307fc;
      }
      iVar15 = 2;
      bVar19 = false;
      bVar7 = true;
      bVar8 = bVar19;
      if (0 < *(int *)((longlong)puVar2 + 0x21c)) goto LAB_140030805;
LAB_140030813:
      if ((*(char *)((longlong)puVar2 + 0x61) == '\0') ||
         ((*(uint *)(param_1 + 0x1a) >> 7 & 1 ^ (uint)puVar2[0x1c]) != 1)) goto LAB_14003089d;
      if (((int)param_1[7] == 0) || (!bVar6 && *(char *)((longlong)param_1 + 0xca) == '\x03')) {
        lVar18 = *(longlong *)(*param_1 + 0x2f8);
        plVar17 = (longlong *)(*param_1 + 0x2f0);
        lVar16 = lVar18 + *plVar17;
        if (lVar16 != 0 && SCARRY8(lVar18,*plVar17) == lVar16 < 0) {
          *(undefined4 *)(param_1 + 7) = 0x313;
          *(undefined1 *)((longlong)param_1 + 0xca) = 2;
          FUN_140032430(param_1,"FOREIGN KEY constraint failed");
          cVar14 = '\x01';
          iVar10 = 0x313;
          bVar9 = *(byte *)(param_1 + 0x1a);
joined_r0x000140030892:
          if ((bVar9 & 0x80) != 0) {
            return cVar14;
          }
LAB_140030974:
          *(int *)(param_1 + 7) = iVar10;
          goto LAB_140030977;
        }
        if ((puVar2[6] >> 0x21 & 1) != 0) {
          puVar2[6] = puVar2[6] & 0xfffffffdffffffff;
          iVar10 = 0xb;
          goto LAB_140030974;
        }
        uVar13 = FUN_140030f30(puVar2,param_1,param_3,param_4);
        iVar10 = (int)uVar13;
        if (iVar10 != 0) {
          if (iVar10 == 5) {
            iVar10 = 5;
            bVar9 = *(byte *)(param_1 + 0x1a);
            cVar14 = '\x05';
            goto joined_r0x000140030892;
          }
          goto LAB_140030974;
        }
        puVar2[0x5e] = 0;
        puVar2[0x5f] = 0;
        *(byte *)((longlong)puVar2 + 0x32) = *(byte *)((longlong)puVar2 + 0x32) & 0xf7;
        *(byte *)((longlong)puVar2 + 0x2c) = *(byte *)((longlong)puVar2 + 0x2c) & 0xfe;
      }
      else {
LAB_140030977:
        FUN_140030c50((longlong)puVar2,0);
        param_1[8] = 0;
      }
      *(undefined4 *)((longlong)puVar2 + 0x2ec) = 0;
      if (!bVar19) goto LAB_1400309aa;
      if ((*(byte *)(param_1 + 0x1a) & 0x10) == 0) goto LAB_140030af8;
LAB_140030ae1:
      uVar13 = param_1[8];
LAB_140030ae5:
      puVar2[0xf] = uVar13;
      puVar2[0x10] = puVar2[0x10] + uVar13;
    }
    param_1[8] = 0;
  }
LAB_140030af8:
  if (-1 < *(int *)((longlong)param_1 + 0x34)) {
    *(int *)(puVar2 + 0x1b) = (int)puVar2[0x1b] + -1;
    uVar11 = *(uint *)(param_1 + 0x1a);
    if (-1 < (char)uVar11) {
      *(int *)(puVar2 + 0x1c) = (int)puVar2[0x1c] + -1;
      uVar11 = *(uint *)(param_1 + 0x1a);
    }
    if ((uVar11 & 0x100) != 0) {
      *(int *)((longlong)puVar2 + 0xdc) = *(int *)((longlong)puVar2 + 0xdc) + -1;
    }
  }
LAB_140030b2a:
  *(undefined4 *)((longlong)param_1 + 0x24) = 0x319c2973;
  if (*(char *)((longlong)puVar2 + 99) == '\0') {
    cVar14 = ((int)param_1[7] == 5) * '\x05';
  }
  else {
    *(undefined4 *)(param_1 + 7) = 7;
    cVar14 = '\0';
  }
  return cVar14;
}

