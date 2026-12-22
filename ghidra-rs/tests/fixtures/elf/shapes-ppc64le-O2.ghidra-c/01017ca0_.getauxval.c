
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

unsigned_long _getauxval(unsigned_long item)

{
  int *piVar1;
  unsigned_long uVar2;
  unsigned_long *puVar3;
  
                    /* local function entry for global function getauxval at {@address 01017c98} */
  if (item == 0x17) {
    return (ulong)DAT_01030932;
  }
  uVar2 = *_DAT_01030938;
  if (uVar2 != 0) {
    puVar3 = _DAT_01030938;
    do {
      if (uVar2 == item) {
        return puVar3[1];
      }
      uVar2 = puVar3[2];
      puVar3 = puVar3 + 2;
    } while (uVar2 != 0);
  }
  piVar1 = __errno_location();
  *piVar1 = 2;
  return 0;
}

