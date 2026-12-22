
void sqlite3ResolveSelfReference
               (long *param_1,undefined8 *param_2,uint param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  long lVar2;
  undefined8 *puVar3;
  long in_FS_OFFSET;
  long *local_d8;
  undefined8 *puStack_d0;
  undefined1 local_c8 [16];
  undefined1 local_b8 [16];
  undefined8 local_a8;
  undefined8 local_98 [5];
  undefined8 *local_70;
  undefined4 local_50;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_c8 = (undefined1  [16])0x0;
  local_a8 = 0;
  puVar3 = local_98;
  for (lVar2 = 0xf; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar3 = 0;
    puVar3 = puVar3 + 1;
  }
  if (param_2 != (undefined8 *)0x0) {
    local_98[3] = *param_2;
    local_98[0]._0_4_ = 1;
    local_50 = 0xffffffff;
    local_70 = param_2;
    if (param_2[0xc] != *(long *)(*(long *)(*param_1 + 0x20) + 0x38)) {
      param_3 = param_3 | 0x40000;
    }
  }
  puStack_d0 = local_98;
  local_d8 = param_1;
  local_b8 = ZEXT416(param_3 | 0x10000) << 0x40;
  iVar1 = sqlite3ResolveExprNames(&local_d8,param_4);
  if ((iVar1 == 0) && (param_5 != 0)) {
    sqlite3ResolveExprListNames(&local_d8,param_5);
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

