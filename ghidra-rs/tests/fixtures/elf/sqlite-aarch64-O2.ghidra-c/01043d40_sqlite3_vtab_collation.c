
char * sqlite3_vtab_collation(int *param_1,uint param_2)

{
  undefined8 *puVar1;
  
  if (((int)param_2 < 0) || (*param_1 <= (int)param_2)) {
    return (char *)0x0;
  }
  if ((*(long *)(*(long *)(*(long *)(*(long *)(param_1 + 0x18) + 0x20) +
                          (long)*(int *)(*(long *)(param_1 + 2) + (ulong)param_2 * 0xc + 8) * 0x38)
                + 0x10) == 0) ||
     (puVar1 = (undefined8 *)sqlite3ExprCompareCollSeq(*(undefined8 *)(param_1 + 0x1a)),
     puVar1 == (undefined8 *)0x0)) {
    return "BINARY";
  }
  return (char *)*puVar1;
}

