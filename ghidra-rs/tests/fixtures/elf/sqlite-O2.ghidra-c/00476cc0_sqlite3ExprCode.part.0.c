
void sqlite3ExprCode_part_0(long param_1,long param_2,int param_3)

{
  int iVar1;
  char cVar2;
  
  iVar1 = sqlite3ExprCodeTarget();
  if (param_3 == iVar1) {
    return;
  }
  cVar2 = 'O';
  if (param_2 != 0) {
    cVar2 = ((*(byte *)(param_2 + 6) & 0x20) == 0) + 'N';
  }
  sqlite3VdbeAddOp3(*(undefined8 *)(param_1 + 0x10),cVar2,iVar1,param_3,0);
  return;
}

