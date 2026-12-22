
int sqlite3_get_table(long param_1,undefined8 param_2,undefined8 *param_3,undefined4 *param_4,
                     undefined4 *param_5,undefined8 *param_6)

{
  ulong *puVar1;
  int iVar2;
  ulong *puVar3;
  undefined8 uVar4;
  ulong *puVar5;
  long in_FS_OFFSET;
  ulong *local_68;
  long local_60;
  undefined8 local_58;
  undefined8 uStack_50;
  int local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  *param_3 = 0;
  if (param_5 != (undefined4 *)0x0) {
    *param_5 = 0;
  }
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = 0;
  }
  if (param_6 != (undefined8 *)0x0) {
    *param_6 = 0;
  }
  local_48 = 0;
  local_60 = 0;
  local_58 = 0x14;
  uStack_50 = 0x100000000;
  iVar2 = sqlite3_initialize();
  if (iVar2 == 0) {
    local_68 = (ulong *)sqlite3Malloc(0xa0);
    if (local_68 != (ulong *)0x0) {
      *local_68 = 0;
      iVar2 = sqlite3_exec(param_1,param_2,sqlite3_get_table_cb,&local_68,param_6);
      puVar3 = local_68;
      *local_68 = (ulong)uStack_50._4_4_;
      if ((char)iVar2 == '\x04') {
        if (1 < (int)uStack_50._4_4_) {
          puVar5 = local_68 + 1;
          puVar1 = local_68 + (ulong)(uStack_50._4_4_ - 2) + 2;
          do {
            if (*puVar5 != 0) {
              sqlite3_free();
            }
            puVar5 = puVar5 + 1;
          } while (puVar1 != puVar5);
        }
        sqlite3_free(puVar3);
        if (local_60 != 0) {
          if (param_6 != (undefined8 *)0x0) {
            sqlite3_free(*param_6);
            uVar4 = sqlite3_mprintf(&DAT_004b7643,local_60);
            *param_6 = uVar4;
          }
          sqlite3_free(local_60);
        }
        *(int *)(param_1 + 0x50) = local_48;
        iVar2 = local_48;
        goto LAB_004b3b9f;
      }
      sqlite3_free(local_60);
      puVar3 = local_68;
      if (iVar2 != 0) {
        if (1 < (int)*local_68) {
          puVar5 = local_68 + 1;
          puVar1 = local_68 + (ulong)((int)*local_68 - 2) + 2;
          do {
            if (*puVar5 != 0) {
              sqlite3_free();
            }
            puVar5 = puVar5 + 1;
          } while (puVar5 != puVar1);
        }
        sqlite3_free(puVar3);
        goto LAB_004b3b9f;
      }
      if (uStack_50._4_4_ < (uint)local_58) {
        puVar3 = (ulong *)sqlite3Realloc(local_68,(ulong)uStack_50._4_4_ << 3);
        puVar5 = local_68;
        if (puVar3 == (ulong *)0x0) {
          if (1 < (int)*local_68) {
            puVar3 = local_68 + 1;
            puVar1 = local_68 + (ulong)((int)*local_68 - 2) + 2;
            do {
              if (*puVar3 != 0) {
                sqlite3_free();
              }
              puVar3 = puVar3 + 1;
            } while (puVar3 != puVar1);
          }
          sqlite3_free(puVar5);
          goto LAB_004b3c20;
        }
      }
      *param_3 = puVar3 + 1;
      if (param_5 != (undefined4 *)0x0) {
        *param_5 = (undefined4)uStack_50;
      }
      if (param_4 != (undefined4 *)0x0) {
        *param_4 = local_58._4_4_;
      }
      goto LAB_004b3b9f;
    }
  }
LAB_004b3c20:
  *(undefined4 *)(param_1 + 0x50) = 7;
  iVar2 = 7;
LAB_004b3b9f:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar2;
}

