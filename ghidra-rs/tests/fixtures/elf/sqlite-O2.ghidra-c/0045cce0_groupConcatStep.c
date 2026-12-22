
void groupConcatStep(long *param_1,int param_2,long *param_3)

{
  uint uVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  undefined4 uVar5;
  int iVar6;
  long lVar7;
  undefined4 *puVar8;
  undefined8 *puVar9;
  undefined4 *puVar10;
  undefined4 *puVar11;
  long lVar12;
  
  if (aType_70[*(ushort *)(*param_3 + 8) & 0x3f] == '\x05') {
    return;
  }
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    puVar9 = (undefined8 *)createAggContext(param_1,0x30);
  }
  else {
    puVar9 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if (puVar9 == (undefined8 *)0x0) {
    return;
  }
  iVar6 = *(int *)((long)puVar9 + 0x14);
  *(undefined4 *)((long)puVar9 + 0x14) = *(undefined4 *)(*(long *)(*param_1 + 0x28) + 0x88);
  if (param_2 == 1) {
    if (iVar6 != 0) {
      uVar1 = *(uint *)(puVar9 + 3);
      if ((ulong)uVar1 + 1 < (ulong)*(uint *)(puVar9 + 2)) {
        *(uint *)(puVar9 + 3) = uVar1 + 1;
        *(undefined1 *)(puVar9[1] + (ulong)uVar1) = 0x2c;
      }
      else {
        iVar6 = sqlite3StrAccumEnlarge(puVar9,1);
        if (0 < iVar6) {
          do {
            uVar1 = *(uint *)(puVar9 + 3);
            *(uint *)(puVar9 + 3) = uVar1 + 1;
            *(undefined1 *)(puVar9[1] + (ulong)uVar1) = 0x2c;
            iVar6 = iVar6 + -1;
          } while (iVar6 != 0);
        }
      }
      goto LAB_0045ce55;
    }
    *(undefined4 *)((long)puVar9 + 0x24) = 1;
    iVar6 = *(int *)(puVar9 + 4);
  }
  else {
    lVar12 = param_3[1];
    if (iVar6 == 0) {
      uVar5 = sqlite3ValueBytes(lVar12,1);
      *(undefined4 *)((long)puVar9 + 0x24) = uVar5;
    }
    else {
      if (lVar12 == 0) {
        sqlite3ValueBytes(0,1);
LAB_0045cf35:
        iVar3 = 0;
      }
      else {
        if (((~*(ushort *)(lVar12 + 8) & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
          lVar7 = *(long *)(lVar12 + 0x10);
        }
        else {
          if ((*(ushort *)(lVar12 + 8) & 1) != 0) {
            sqlite3ValueBytes(lVar12,1);
            goto LAB_0045cf35;
          }
          lVar7 = valueToText();
          lVar12 = param_3[1];
        }
        iVar3 = sqlite3ValueBytes(lVar12,1);
        if (lVar7 == 0) goto LAB_0045cf35;
        sqlite3_str_append(puVar9,lVar7,iVar3);
      }
      lVar12 = puVar9[5];
      iVar6 = *(int *)(puVar9 + 4);
      if (*(int *)((long)puVar9 + 0x24) == iVar3) {
        if (lVar12 == 0) goto LAB_0045ce58;
LAB_0045cdc9:
        iVar4 = sqlite3_initialize();
        if ((iVar4 == 0) &&
           (puVar8 = (undefined4 *)sqlite3Realloc(lVar12,(long)iVar6 << 2),
           puVar8 != (undefined4 *)0x0)) {
LAB_0045cdf9:
          iVar6 = *(int *)(puVar9 + 4);
LAB_0045cdfd:
          if (0 < iVar6) {
            puVar8[(long)iVar6 + -1] = iVar3;
            iVar6 = *(int *)(puVar9 + 4);
          }
          puVar9[5] = puVar8;
          goto LAB_0045ce58;
        }
      }
      else {
        if (lVar12 != 0) goto LAB_0045cdc9;
        iVar4 = sqlite3_initialize();
        if ((iVar4 == 0) &&
           (puVar8 = (undefined4 *)sqlite3Malloc((long)(iVar6 + 1) << 2),
           puVar8 != (undefined4 *)0x0)) {
          iVar6 = *(int *)(puVar9 + 4);
          if (1 < iVar6) {
            puVar10 = puVar8;
            do {
              puVar11 = puVar10 + 1;
              *puVar10 = *(undefined4 *)((long)puVar9 + 0x24);
              puVar10 = puVar11;
            } while (puVar8 + (iVar6 - 1) != puVar11);
            goto LAB_0045cdf9;
          }
          goto LAB_0045cdfd;
        }
      }
      *(undefined1 *)((long)puVar9 + 0x1c) = 7;
      if (*(int *)((long)puVar9 + 0x14) != 0) {
        bVar2 = *(byte *)((long)puVar9 + 0x1d);
        if ((bVar2 & 4) != 0) {
          if (puVar9[1] != 0) {
            sqlite3DbFreeNN(*puVar9);
            bVar2 = *(byte *)((long)puVar9 + 0x1d);
          }
          *(byte *)((long)puVar9 + 0x1d) = bVar2 & 0xfb;
        }
        *(undefined4 *)(puVar9 + 2) = 0;
        iVar6 = *(int *)(puVar9 + 4);
        *(undefined4 *)(puVar9 + 3) = 0;
        puVar9[1] = 0;
        goto LAB_0045ce58;
      }
    }
LAB_0045ce55:
    iVar6 = *(int *)(puVar9 + 4);
  }
LAB_0045ce58:
  lVar12 = *param_3;
  *(int *)(puVar9 + 4) = iVar6 + 1;
  if (lVar12 == 0) {
LAB_0045ced0:
    sqlite3ValueBytes(lVar12,1);
    return;
  }
  if (((~*(ushort *)(lVar12 + 8) & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
    lVar7 = *(long *)(lVar12 + 0x10);
  }
  else {
    if ((*(ushort *)(lVar12 + 8) & 1) != 0) goto LAB_0045ced0;
    lVar7 = valueToText();
    lVar12 = *param_3;
  }
  uVar5 = sqlite3ValueBytes(lVar12,1);
  if (lVar7 == 0) {
    return;
  }
  sqlite3_str_append(puVar9,lVar7,uVar5);
  return;
}

