
void * sqlite3_serialize(long param_1,long param_2,size_t *param_3,ulong param_4)

{
  int iVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  void *__dest;
  size_t sVar6;
  void *__dest_00;
  size_t *psVar7;
  long in_FS_OFFSET;
  undefined8 local_50;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == 0) {
    param_2 = **(long **)(param_1 + 0x20);
  }
  lVar4 = memdbFromDbSchema(param_1,param_2);
  iVar1 = sqlite3FindDbName(param_1,param_2);
  if (param_3 == (size_t *)0x0) {
    if (-1 < iVar1) {
      if (lVar4 != 0) {
        psVar7 = *(size_t **)(lVar4 + 8);
        if ((param_4 & 1) == 0) goto LAB_004b3e8e;
LAB_004b3d8e:
        __dest = (void *)psVar7[3];
        goto LAB_004b3d93;
      }
LAB_004b3dd1:
      lVar4 = *(long *)((long)iVar1 * 0x20 + *(long *)(param_1 + 0x20) + 8);
      if (lVar4 != 0) {
        iVar1 = *(int *)(*(long *)(lVar4 + 8) + 0x34);
        lVar5 = sqlite3_mprintf("PRAGMA \"%w\".page_count",param_2);
        if (lVar5 == 0) {
          sqlite3_free(0);
        }
        else {
          iVar2 = sqlite3LockAndPrepare(param_1,lVar5,0xffffffff,0x80,0,&local_50,0);
          sqlite3_free(lVar5);
          if (iVar2 == 0) {
            iVar2 = sqlite3_step(local_50);
            if (iVar2 == 100) {
              lVar5 = sqlite3_column_int64(local_50,0);
              sVar6 = (size_t)iVar1;
              if (param_3 != (size_t *)0x0) {
                *param_3 = sVar6 * lVar5;
              }
              if ((param_4 & 1) != 0) goto LAB_004b3e51;
              iVar1 = sqlite3_initialize();
              if (iVar1 != 0) goto LAB_004b3e51;
              __dest = (void *)sqlite3Malloc(sVar6 * lVar5);
              if (__dest == (void *)0x0) goto LAB_004b3e51;
              iVar1 = sqlite3_column_int(local_50,0);
              if (0 < iVar1) {
                iVar2 = 1;
                lVar4 = **(long **)(lVar4 + 8);
                __dest_00 = __dest;
                do {
                  local_48 = 0;
                  iVar3 = (**(code **)(lVar4 + 0x108))(lVar4,iVar2,&local_48,0);
                  if (iVar3 == 0) {
                    memcpy(__dest_00,*(void **)(local_48 + 8),sVar6);
                  }
                  else {
                    memset(__dest_00,0,sVar6);
                  }
                  if (local_48 != 0) {
                    sqlite3PagerUnrefNotNull();
                  }
                  iVar2 = iVar2 + 1;
                  __dest_00 = (void *)((long)__dest_00 + sVar6);
                } while (iVar2 <= iVar1);
              }
            }
            else {
LAB_004b3e51:
              __dest = (void *)0x0;
            }
            sqlite3_finalize(local_50);
            goto LAB_004b3d93;
          }
        }
      }
    }
  }
  else {
    *param_3 = 0xffffffffffffffff;
    if (-1 < iVar1) {
      if (lVar4 == 0) goto LAB_004b3dd1;
      psVar7 = *(size_t **)(lVar4 + 8);
      *param_3 = *psVar7;
      if ((param_4 & 1) != 0) goto LAB_004b3d8e;
LAB_004b3e8e:
      sVar6 = *psVar7;
      iVar1 = sqlite3_initialize();
      if (iVar1 == 0) {
        __dest = (void *)sqlite3Malloc(sVar6);
        if (__dest != (void *)0x0) {
          memcpy(__dest,(void *)psVar7[3],*psVar7);
        }
        goto LAB_004b3d93;
      }
    }
  }
  __dest = (void *)0x0;
LAB_004b3d93:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return __dest;
}

