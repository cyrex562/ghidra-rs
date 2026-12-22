
int sqlite3_deserialize(long param_1,long param_2,long param_3,undefined8 param_4,long param_5,
                       uint param_6)

{
  undefined8 *puVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  undefined8 uVar5;
  long in_FS_OFFSET;
  undefined8 local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == 0) {
    param_2 = **(long **)(param_1 + 0x20);
  }
  iVar2 = sqlite3FindDbName(param_1,param_2);
  if (iVar2 < 2) {
    iVar3 = 1;
    uVar5 = 0;
    if (iVar2 == 0) goto LAB_004b4070;
  }
  else {
LAB_004b4070:
    lVar4 = sqlite3_mprintf("ATTACH x AS %Q",param_2);
    if (lVar4 == 0) {
      iVar3 = 7;
      uVar5 = 0;
    }
    else {
      iVar3 = sqlite3LockAndPrepare(param_1,lVar4,0xffffffff,0x80,0,&local_48,0);
      sqlite3_free(lVar4);
      uVar5 = local_48;
      if (iVar3 == 0) {
        *(byte *)(param_1 + 0xc6) = *(byte *)(param_1 + 0xc6) | 4;
        *(char *)(param_1 + 0xc4) = (char)iVar2;
        iVar2 = sqlite3_step(local_48);
        *(byte *)(param_1 + 0xc6) = *(byte *)(param_1 + 0xc6) & 0xfb;
        if (iVar2 == 0x65) {
          lVar4 = memdbFromDbSchema(param_1,param_2);
          if (lVar4 != 0) {
            puVar1 = *(undefined8 **)(lVar4 + 8);
            *puVar1 = param_4;
            lVar4 = DAT_004d92e8;
            puVar1[3] = param_3;
            puVar1[1] = param_5;
            if (lVar4 < param_5) {
              lVar4 = param_5;
            }
            *(uint *)((long)puVar1 + 0x2c) = param_6;
            puVar1[2] = lVar4;
            sqlite3_finalize(local_48);
            goto LAB_004b4032;
          }
        }
        iVar3 = 1;
      }
    }
  }
  sqlite3_finalize(uVar5);
  if ((param_3 != 0) && ((param_6 & 1) != 0)) {
    sqlite3_free(param_3);
  }
LAB_004b4032:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

