
undefined8 sqlite3InitCallback(long *param_1,undefined8 param_2,long param_3)

{
  uint uVar1;
  char cVar2;
  undefined1 uVar3;
  byte bVar4;
  long lVar5;
  undefined8 uVar6;
  long lVar7;
  char *pcVar8;
  ulong uVar9;
  byte *pbVar10;
  long lVar11;
  byte *pbVar12;
  undefined8 local_28;
  
  lVar11 = *param_1;
  lVar5 = param_1[2];
  *(uint *)(lVar11 + 0x2c) = *(uint *)(lVar11 + 0x2c) | 0x40;
  if (param_3 == 0) {
    return 0;
  }
  cVar2 = *(char *)(lVar11 + 99);
  *(int *)((long)param_1 + 0x1c) = *(int *)((long)param_1 + 0x1c) + 1;
  if (cVar2 != '\0') {
    corruptSchema(param_1,param_3,0);
    return 1;
  }
  pbVar12 = *(byte **)(param_3 + 0x18);
  if (pbVar12 == (byte *)0x0) {
LAB_01071bfc:
    pcVar8 = (char *)0x0;
  }
  else {
    pbVar10 = *(byte **)(param_3 + 0x20);
    if (pbVar10 == (byte *)0x0) {
      lVar7 = *(long *)(param_3 + 8);
      if (lVar7 == 0) goto LAB_01071bfc;
    }
    else {
      if (((*pbVar10 & 0xdf) == 0x43) && ((pbVar10[1] & 0xdf) == 0x52)) {
        uVar3 = *(undefined1 *)(lVar11 + 0xc4);
        *(char *)(lVar11 + 0xc4) = (char)lVar5;
        bVar4 = *pbVar12;
        if (bVar4 - 0x30 < 10) {
          uVar9 = 0;
          do {
            pbVar12 = pbVar12 + 1;
            uVar9 = (uVar9 * 10 + (ulong)bVar4) - 0x30;
            if (0x100000000 < uVar9) goto LAB_01071c78;
            bVar4 = *pbVar12;
          } while (0xfffffff5 < bVar4 - 0x3a);
          uVar1 = (uint)uVar9;
          if (bVar4 != 0) {
            uVar1 = 0;
          }
          *(uint *)(lVar11 + 0xc0) = uVar1;
          if ((bVar4 == 0) &&
             (((uint)uVar9 <= *(uint *)(param_1 + 4) || (*(uint *)(param_1 + 4) == 0))))
          goto LAB_01071cac;
        }
        else {
LAB_01071c78:
          *(undefined4 *)(lVar11 + 0xc0) = 0;
        }
        if (DAT_01118551 != '\0') {
          corruptSchema(param_1,param_3,"invalid rootpage");
        }
LAB_01071cac:
        *(long *)(lVar11 + 200) = param_3;
        *(byte *)(lVar11 + 0xc6) = *(byte *)(lVar11 + 0xc6) & 0xfe;
        local_28 = 0;
        sqlite3Prepare(lVar11,*(undefined8 *)(param_3 + 0x20),0xffffffff,0,0,&local_28,0);
        uVar1 = *(uint *)(lVar11 + 0x50);
        *(undefined1 *)(lVar11 + 0xc4) = uVar3;
        if ((uVar1 != 0) && ((*(byte *)(lVar11 + 0xc6) & 1) == 0)) {
          if (*(int *)((long)param_1 + 0x14) < (int)uVar1) {
            *(uint *)((long)param_1 + 0x14) = uVar1;
          }
          if (uVar1 != 9) {
            if (uVar1 == 7) {
              sqlite3OomFault(lVar11);
            }
            else if ((uVar1 & 0xff) != 6) {
              uVar6 = sqlite3_errmsg(lVar11);
              corruptSchema(param_1,param_3,uVar6);
            }
          }
        }
        *(undefined ***)(lVar11 + 200) = &sqlite3StdType;
        sqlite3_finalize(local_28);
        return 0;
      }
      lVar7 = *(long *)(param_3 + 8);
      if ((lVar7 == 0) || (*pbVar10 != 0)) goto LAB_01071bfc;
    }
    lVar5 = sqlite3FindIndex(lVar11,lVar7,
                             *(undefined8 *)(*(long *)(lVar11 + 0x20) + (long)(int)lVar5 * 0x20));
    if (lVar5 == 0) {
      pcVar8 = "orphan index";
    }
    else {
      bVar4 = *pbVar12;
      if (bVar4 - 0x30 < 10) {
        uVar9 = 0;
        do {
          pbVar12 = pbVar12 + 1;
          uVar9 = (uVar9 * 10 + (ulong)bVar4) - 0x30;
          if (0x100000000 < uVar9) goto LAB_01071c08;
          bVar4 = *pbVar12;
        } while (0xfffffff5 < bVar4 - 0x3a);
        uVar1 = 0;
        if (bVar4 == 0) {
          uVar1 = (uint)uVar9;
        }
        *(uint *)(lVar5 + 0x58) = uVar1;
        if (((bVar4 == 0) && (1 < uVar1)) && ((uint)uVar9 <= *(uint *)(param_1 + 4))) {
          lVar11 = *(long *)(*(long *)(lVar5 + 0x18) + 0x10);
          if (lVar11 == 0) {
            return 0;
          }
          while ((lVar11 == lVar5 || (*(uint *)(lVar11 + 0x58) != uVar1))) {
            lVar11 = *(long *)(lVar11 + 0x28);
            if (lVar11 == 0) {
              return 0;
            }
          }
        }
      }
      else {
LAB_01071c08:
        *(undefined4 *)(lVar5 + 0x58) = 0;
      }
      if (DAT_01118551 == '\0') {
        return 0;
      }
      pcVar8 = "invalid rootpage";
    }
  }
  corruptSchema(param_1,param_3,pcVar8);
  return 0;
}

