
long sqlite3ExprAddCollateString(undefined8 *param_1,long param_2,char *param_3)

{
  size_t sVar1;
  long lVar2;
  long in_FS_OFFSET;
  char *local_38;
  uint local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_38 = param_3;
  if (param_3 != (char *)0x0) {
    sVar1 = strlen(param_3);
    local_30 = (uint)sVar1 & 0x3fffffff;
    if ((sVar1 & 0x3fffffff) != 0) {
      lVar2 = sqlite3ExprAlloc(*param_1,0x70,&local_38,0);
      if (lVar2 != 0) {
        *(uint *)(lVar2 + 4) = *(uint *)(lVar2 + 4) | 0x1100;
        *(long *)(lVar2 + 0x10) = param_2;
        goto LAB_0040b95a;
      }
    }
  }
  lVar2 = param_2;
LAB_0040b95a:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return lVar2;
}

