
undefined8
memdbOpen(undefined8 param_1,char *param_2,undefined1 (*param_3) [16],uint param_4,uint *param_5)

{
  undefined8 uVar1;
  int iVar2;
  size_t sVar3;
  undefined1 (*pauVar4) [16];
  undefined8 *puVar5;
  undefined8 *puVar6;
  uint local_40;
  
  *(undefined8 *)param_3[1] = 0;
  *param_3 = (undefined1  [16])0x0;
  if (((param_2 == (char *)0x0) || (sVar3 = strlen(param_2), (sVar3 & 0x3ffffffe) == 0)) ||
     (*param_2 != '/')) {
    pauVar4 = (undefined1 (*) [16])sqlite3Malloc(0x48);
    if (pauVar4 == (undefined1 (*) [16])0x0) {
      return 7;
    }
    *(undefined8 *)pauVar4[4] = 0;
    pauVar4[2] = (undefined1  [16])0x0;
    *pauVar4 = (undefined1  [16])0x0;
    *(undefined4 *)(pauVar4[2] + 0xc) = 3;
    pauVar4[1] = (undefined1  [16])0x0;
    pauVar4[3] = (undefined1  [16])0x0;
    *(undefined8 *)pauVar4[1] = DAT_004d92e8;
  }
  else {
    if (0 < memdb_g) {
      puVar5 = DAT_004db5f8 + memdb_g;
      puVar6 = DAT_004db5f8;
      do {
        pauVar4 = (undefined1 (*) [16])*puVar6;
        iVar2 = strcmp(*(char **)pauVar4[4],param_2);
        if (iVar2 == 0) {
          *(int *)(pauVar4[3] + 8) = *(int *)(pauVar4[3] + 8) + 1;
          goto LAB_00408bcf;
        }
        puVar6 = puVar6 + 1;
      } while (puVar6 != puVar5);
    }
    local_40 = (uint)sVar3;
    pauVar4 = (undefined1 (*) [16])sqlite3Malloc((local_40 & 0x3fffffff) + 0x4b);
    if (pauVar4 == (undefined1 (*) [16])0x0) {
      return 7;
    }
    puVar5 = (undefined8 *)sqlite3Realloc(DAT_004db5f8,(long)(memdb_g + 1) << 3);
    if (puVar5 == (undefined8 *)0x0) {
      sqlite3_free(pauVar4);
      return 7;
    }
    DAT_004db5f8 = puVar5;
    puVar5[memdb_g] = pauVar4;
    memdb_g = memdb_g + 1;
    *(undefined8 *)pauVar4[4] = 0;
    pauVar4[1] = (undefined1  [16])0x0;
    pauVar4[2] = (undefined1  [16])0x0;
    *pauVar4 = (undefined1  [16])0x0;
    pauVar4[3] = (undefined1  [16])0x0;
    uVar1 = DAT_004d92e8;
    *(undefined4 *)(pauVar4[2] + 0xc) = 3;
    *(undefined8 *)pauVar4[1] = uVar1;
    *(undefined1 **)pauVar4[4] = pauVar4[4] + 8;
    memcpy(pauVar4[4] + 8,param_2,(long)(int)((local_40 & 0x3fffffff) + 1));
    *(undefined8 *)pauVar4[2] = 8;
    *(undefined4 *)(pauVar4[3] + 8) = 1;
  }
LAB_00408bcf:
  *(undefined1 (**) [16])(*param_3 + 8) = pauVar4;
  if (param_5 != (uint *)0x0) {
    *param_5 = param_4 | 0x80;
  }
  *(undefined1 **)*param_3 = memdb_io_methods;
  return 0;
}

