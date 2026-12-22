
void instrFunc(long *param_1,undefined8 param_2,long *param_3)

{
  byte *pbVar1;
  char cVar2;
  char cVar3;
  byte bVar4;
  undefined8 *puVar5;
  bool bVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  long lVar10;
  char *__s1;
  long lVar11;
  char *pcVar12;
  long lVar13;
  int iVar14;
  char *local_50;
  
  cVar2 = aType_70[*(ushort *)(*param_3 + 8) & 0x3f];
  cVar3 = aType_70[*(ushort *)(param_3[1] + 8) & 0x3f];
  if (cVar2 == '\x05') {
    return;
  }
  if (cVar3 == '\x05') {
    return;
  }
  iVar7 = sqlite3ValueBytes(*param_3,1);
  iVar8 = sqlite3ValueBytes(param_3[1]);
  if (iVar8 < 1) {
    puVar5 = (undefined8 *)*param_1;
    if ((*(byte *)((long)puVar5 + 9) & 0x24) == 0) {
      *puVar5 = 1;
      *(undefined2 *)(puVar5 + 1) = 4;
      return;
    }
    vdbeReleaseAndSetInt64(puVar5,1);
    return;
  }
  lVar10 = *param_3;
  if (cVar2 == '\x04') {
    if (cVar3 != '\x04') goto LAB_0044e88c;
    __s1 = (char *)sqlite3_value_blob(lVar10);
    local_50 = (char *)sqlite3_value_blob(param_3[1]);
    bVar6 = false;
LAB_0044ea84:
    if ((local_50 == (char *)0x0) || ((iVar7 != 0 && (__s1 == (char *)0x0)))) goto LAB_0044ea9e;
    lVar11 = 0;
    lVar10 = 0;
LAB_0044e948:
    if (iVar8 <= iVar7) {
      iVar14 = 1;
      cVar2 = *local_50;
      do {
        while( true ) {
          if ((*__s1 == cVar2) && (iVar9 = memcmp(__s1,local_50,(long)iVar8), iVar9 == 0)) {
            if (iVar8 <= iVar7) {
              lVar13 = (long)iVar14;
              goto LAB_0044e9ba;
            }
            goto LAB_0044e9b8;
          }
          iVar14 = iVar14 + 1;
          iVar7 = iVar7 + -1;
          pcVar12 = __s1 + 1;
          if (!bVar6) break;
          bVar4 = __s1[1];
          while ((bVar4 & 0xc0) == 0x80) {
            pbVar1 = (byte *)(pcVar12 + 1);
            pcVar12 = pcVar12 + 1;
            iVar7 = iVar7 + -1;
            bVar4 = *pbVar1;
          }
          __s1 = pcVar12;
          if (iVar7 < iVar8) goto LAB_0044e9b8;
        }
        __s1 = pcVar12;
      } while (iVar8 <= iVar7);
    }
LAB_0044e9b8:
    lVar13 = 0;
LAB_0044e9ba:
    param_1 = (long *)*param_1;
    if ((*(byte *)((long)param_1 + 9) & 0x24) == 0) {
      *param_1 = lVar13;
      *(undefined2 *)(param_1 + 1) = 4;
    }
    else {
      vdbeReleaseAndSetInt64();
    }
    if (lVar10 == 0) goto LAB_0044e9fe;
  }
  else {
    if (cVar3 != '\x04') {
      __s1 = (char *)0x0;
      if (lVar10 != 0) {
        if (((~*(ushort *)(lVar10 + 8) & 0x202) == 0) && (*(char *)(lVar10 + 10) == '\x01')) {
          __s1 = *(char **)(lVar10 + 0x10);
        }
        else if ((*(ushort *)(lVar10 + 8) & 1) == 0) {
          __s1 = (char *)valueToText(lVar10);
        }
        else {
          __s1 = (char *)0x0;
        }
      }
      lVar10 = param_3[1];
      if (lVar10 == 0) goto LAB_0044ea9e;
      if (((~*(ushort *)(lVar10 + 8) & 0x202) == 0) && (*(char *)(lVar10 + 10) == '\x01')) {
        local_50 = *(char **)(lVar10 + 0x10);
        bVar6 = true;
      }
      else {
        if ((*(ushort *)(lVar10 + 8) & 1) != 0) goto LAB_0044ea9e;
        local_50 = (char *)valueToText();
        bVar6 = true;
      }
      goto LAB_0044ea84;
    }
LAB_0044e88c:
    lVar10 = sqlite3_value_dup(lVar10);
    if (lVar10 == 0) {
LAB_0044ea9e:
      sqlite3_result_error_nomem(param_1);
      return;
    }
    if (((~*(ushort *)(lVar10 + 8) & 0x202) == 0) && (*(char *)(lVar10 + 10) == '\x01')) {
      __s1 = *(char **)(lVar10 + 0x10);
joined_r0x0044ebb1:
      if (__s1 != (char *)0x0) {
        iVar7 = sqlite3ValueBytes(lVar10,1);
        lVar11 = sqlite3_value_dup(param_3[1]);
        if (lVar11 != 0) {
          if (((~*(ushort *)(lVar11 + 8) & 0x202) == 0) && (*(char *)(lVar11 + 10) == '\x01')) {
            local_50 = *(char **)(lVar11 + 0x10);
          }
          else {
            if ((*(ushort *)(lVar11 + 8) & 1) != 0) goto LAB_0044ec0d;
            local_50 = (char *)valueToText(lVar11,1);
          }
          if (local_50 != (char *)0x0) {
            iVar8 = sqlite3ValueBytes(lVar11);
            bVar6 = true;
            goto LAB_0044e948;
          }
        }
LAB_0044ec0d:
        sqlite3_result_error_nomem(param_1);
        goto LAB_0044e9dd;
      }
    }
    else if ((*(ushort *)(lVar10 + 8) & 1) == 0) {
      __s1 = (char *)valueToText(lVar10,1);
      goto joined_r0x0044ebb1;
    }
    lVar11 = 0;
    sqlite3_result_error_nomem(param_1);
  }
LAB_0044e9dd:
  if (((*(byte *)(lVar10 + 9) & 0x24) != 0) || (*(int *)(lVar10 + 0x20) != 0)) {
    vdbeMemClear(lVar10);
  }
  sqlite3DbFreeNN(*(undefined8 *)(lVar10 + 0x28),lVar10);
LAB_0044e9fe:
  if (lVar11 == 0) {
    return;
  }
  if (((*(byte *)(lVar11 + 9) & 0x24) != 0) || (*(int *)(lVar11 + 0x20) != 0)) {
    vdbeMemClear(lVar11);
  }
  sqlite3DbFreeNN(*(undefined8 *)(lVar11 + 0x28),lVar11);
  return;
}

