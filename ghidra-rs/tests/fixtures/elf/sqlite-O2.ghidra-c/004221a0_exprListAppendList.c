
int * exprListAppendList(long *param_1,int *param_2,int *param_3,int param_4)

{
  long lVar1;
  int iVar2;
  undefined1 *puVar3;
  int iVar4;
  long *plVar5;
  undefined1 *puVar6;
  long in_FS_OFFSET;
  int local_5c;
  undefined1 local_44 [4];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_3 != (int *)0x0) {
    local_5c = 0;
    if (param_2 != (int *)0x0) {
      local_5c = *param_2;
    }
    if (0 < *param_3) {
      plVar5 = (long *)(param_3 + 2);
      iVar4 = 0;
      do {
        lVar1 = *param_1;
        if (*plVar5 == 0) {
          if (*(char *)(lVar1 + 99) != '\0') break;
          puVar3 = (undefined1 *)0x0;
          if (param_4 != 0) {
LAB_00422296:
            puVar3 = (undefined1 *)0x0;
            puVar6 = (undefined1 *)0x0;
LAB_0042229c:
            iVar2 = sqlite3ExprIsInteger(puVar6,local_44);
            if (iVar2 != 0) {
              *(uint *)(puVar6 + 4) = *(uint *)(puVar6 + 4) & 0xcffffbff;
              *puVar6 = 0x78;
              *(undefined8 *)(puVar6 + 8) = 0;
            }
          }
        }
        else {
          puVar3 = (undefined1 *)exprDup(lVar1,*plVar5,0,0);
          if (*(char *)(lVar1 + 99) != '\0') {
            if (puVar3 != (undefined1 *)0x0) {
              sqlite3ExprDeleteNN(lVar1,puVar3);
            }
            break;
          }
          if (param_4 != 0) {
            if (puVar3 == (undefined1 *)0x0) goto LAB_00422296;
            puVar6 = puVar3;
            do {
              if ((*(uint *)(puVar6 + 4) & 0x41000) == 0) break;
              if ((*(uint *)(puVar6 + 4) & 0x40000) == 0) {
                puVar6 = *(undefined1 **)(puVar6 + 0x10);
              }
              else {
                puVar6 = *(undefined1 **)(*(long *)(puVar6 + 0x20) + 8);
              }
            } while (puVar6 != (undefined1 *)0x0);
            goto LAB_0042229c;
          }
        }
        param_2 = (int *)sqlite3ExprListAppend(param_1,param_2,puVar3);
        if (param_2 != (int *)0x0) {
          *(char *)(param_2 + (long)(local_5c + iVar4) * 6 + 6) = (char)plVar5[2];
        }
        iVar4 = iVar4 + 1;
        plVar5 = plVar5 + 3;
      } while (iVar4 < *param_3);
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_2;
}

