
bool windowExprGtZero(long *param_1,long param_2)

{
  ushort uVar1;
  int iVar2;
  undefined8 *puVar3;
  bool bVar4;
  undefined8 *local_8;
  
  local_8 = (undefined8 *)0x0;
  if (param_2 != 0) {
    valueFromExpr(*param_1,param_2,*(undefined1 *)(*param_1 + 0x60),0x43,&local_8);
    puVar3 = local_8;
    if (local_8 != (undefined8 *)0x0) {
      uVar1 = *(ushort *)(local_8 + 1);
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 >> 3 & 1) == 0) {
          if ((uVar1 & 0x12) == 0) {
            iVar2 = 0;
          }
          else {
            iVar2 = 0;
            if (local_8[2] != 0) {
              iVar2 = memIntValue();
            }
          }
        }
        else {
          iVar2 = doubleToInt64(*local_8);
        }
      }
      else {
        iVar2 = (int)*local_8;
      }
      bVar4 = 0 < iVar2;
      goto LAB_010d1c54;
    }
  }
  bVar4 = false;
  puVar3 = local_8;
LAB_010d1c54:
  sqlite3ValueFree(puVar3);
  return bVar4;
}

