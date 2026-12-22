
char * sqlite3_vtab_collation(int *param_1,int param_2)

{
  long lVar1;
  long lVar2;
  undefined8 *puVar3;
  char *pcVar4;
  
  pcVar4 = (char *)0x0;
  if ((-1 < param_2) && (param_2 < *param_1)) {
    lVar1 = *(long *)((long)*(int *)(*(long *)(param_1 + 2) + (long)param_2 * 0xc + 8) * 0x38 +
                     *(long *)(*(long *)(param_1 + 0x18) + 0x20));
    lVar2 = *(long *)(lVar1 + 0x10);
    if (lVar2 != 0) {
      if ((*(byte *)(lVar1 + 5) & 2) == 0) {
        puVar3 = (undefined8 *)
                 sqlite3BinaryCompareCollSeq
                           (*(undefined8 *)(param_1 + 0x1a),lVar2,*(undefined8 *)(lVar1 + 0x18));
      }
      else {
        puVar3 = (undefined8 *)
                 sqlite3BinaryCompareCollSeq
                           (*(undefined8 *)(param_1 + 0x1a),*(undefined8 *)(lVar1 + 0x18),lVar2);
      }
      if (puVar3 == (undefined8 *)0x0) {
        return "BINARY";
      }
      return (char *)*puVar3;
    }
    pcVar4 = "BINARY";
  }
  return pcVar4;
}

