
undefined8
memdbOpen(undefined8 param_1,c_char *param_2,undefined8 *param_3,uint param_4,uint *param_5)

{
  uint uVar1;
  undefined8 uVar2;
  int iVar3;
  usize uVar4;
  undefined8 *puVar5;
  long *plVar6;
  long lVar7;
  ulong uVar8;
  
  *param_3 = 0;
  param_3[1] = 0;
  param_3[2] = 0;
  if (param_2 != (c_char *)0x0) {
    uVar4 = strlen(param_2);
    uVar1 = (uint)uVar4 & 0x3fffffff;
    if ((1 < uVar1) && (*param_2 == 0x2f)) {
      uVar8 = (ulong)memdb_g_0;
      if (0 < (int)memdb_g_0) {
        plVar6 = memdb_g_1;
        do {
          lVar7 = *plVar6;
          iVar3 = strcmp(*(char **)(lVar7 + 0x40),(char *)param_2);
          if (iVar3 == 0) {
            *(int *)(lVar7 + 0x38) = *(int *)(lVar7 + 0x38) + 1;
            param_3[1] = lVar7;
            goto joined_r0x010f3bf0;
          }
          uVar8 = uVar8 - 1;
          plVar6 = plVar6 + 1;
        } while (uVar8 != 0);
      }
      puVar5 = (undefined8 *)sqlite3Malloc(uVar1 + 0x4b);
      if (puVar5 == (undefined8 *)0x0) {
        return 7;
      }
      plVar6 = (long *)sqlite3Realloc(memdb_g_1,(long)(int)memdb_g_0 * 8 + 8);
      if (plVar6 == (long *)0x0) {
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(puVar5);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar5);
        return 7;
      }
      memdb_g_1 = plVar6;
      plVar6[(int)memdb_g_0] = (long)puVar5;
      memdb_g_0 = memdb_g_0 + 1;
      puVar5[8] = 0;
      puVar5[1] = 0;
      *puVar5 = 0;
      puVar5[3] = 0;
      puVar5[2] = 0;
      puVar5[5] = 0;
      puVar5[4] = 0;
      puVar5[7] = 0;
      puVar5[6] = 0;
      uVar2 = DAT_011186d0;
      *(undefined4 *)((long)puVar5 + 0x2c) = 3;
      puVar5[2] = uVar2;
      puVar5[8] = puVar5 + 9;
      memcpyFast((____u8)(puVar5 + 9),param_2,(ulong)(uVar1 + 1));
      puVar5[4] = 8;
      *(undefined4 *)(puVar5 + 7) = 1;
      param_3[1] = puVar5;
      goto joined_r0x010f3bf0;
    }
  }
  puVar5 = (undefined8 *)sqlite3Malloc(0x48);
  if (puVar5 == (undefined8 *)0x0) {
    return 7;
  }
  puVar5[8] = 0;
  puVar5[1] = 0;
  *puVar5 = 0;
  puVar5[3] = 0;
  puVar5[2] = 0;
  puVar5[5] = 0;
  puVar5[4] = 0;
  puVar5[7] = 0;
  puVar5[6] = 0;
  uVar2 = DAT_011186d0;
  *(undefined4 *)((long)puVar5 + 0x2c) = 3;
  puVar5[2] = uVar2;
  param_3[1] = puVar5;
joined_r0x010f3bf0:
  if (param_5 != (uint *)0x0) {
    *param_5 = param_4 | 0x80;
  }
  *param_3 = memdb_io_methods;
  return 0;
}

