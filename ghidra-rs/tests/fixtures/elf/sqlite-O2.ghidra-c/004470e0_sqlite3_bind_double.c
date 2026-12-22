
ulong sqlite3_bind_double(ulong param_1,long param_2,int param_3)

{
  ulong uVar1;
  ulong *puVar2;
  
  uVar1 = vdbeUnbind(param_2,param_3);
  if ((int)uVar1 == 0) {
    puVar2 = (ulong *)(((long)param_3 + -1) * 0x38 + *(long *)(param_2 + 0x88));
    if ((*(byte *)((long)puVar2 + 9) & 0x24) == 0) {
      *(undefined2 *)(puVar2 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar2);
      uVar1 = uVar1 & 0xffffffff;
    }
    if (((~param_1 & 0x7ff0000000000000) != 0) || ((param_1 & 0xfffffffffffff) == 0)) {
      *puVar2 = param_1;
      *(undefined2 *)(puVar2 + 1) = 8;
      return uVar1;
    }
  }
  return uVar1;
}

