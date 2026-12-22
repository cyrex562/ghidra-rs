
ulong * FUN_01016f58(ulong param_1)

{
  ulong *puVar1;
  int *piVar2;
  
                    /* Unresolved local var: bool is_comptime@[???] */
  if ((param_1 >> 0x3a == 0) &&
     (puVar1 = (ulong *)FUN_01017268(param_1 + 8,3), puVar1 != (ulong *)0x0)) {
                    /* Unresolved local var: c.malloc.Header * header@[???] */
    *puVar1 = param_1 << 6 | 3;
    return puVar1 + 1;
  }
  piVar2 = __errno_location();
  *piVar2 = 0xc;
  return (ulong *)0x0;
}

