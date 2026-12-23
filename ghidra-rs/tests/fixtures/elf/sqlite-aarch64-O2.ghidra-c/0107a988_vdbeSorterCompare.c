
void vdbeSorterCompare(long param_1,int *param_2,undefined8 param_3,undefined4 param_4,
                      undefined8 param_5,undefined4 param_6)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x18);
  if (*param_2 == 0) {
    sqlite3VdbeRecordUnpack(*(undefined8 *)(*(long *)(param_1 + 0x10) + 0x28),param_6,param_5,uVar1)
    ;
    *param_2 = 1;
  }
  sqlite3VdbeRecordCompareWithSkip(param_4,param_3,uVar1,0);
  return;
}

