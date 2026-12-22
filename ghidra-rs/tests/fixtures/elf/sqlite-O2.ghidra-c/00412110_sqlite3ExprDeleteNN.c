
void sqlite3ExprDeleteNN(undefined8 param_1,char *param_2)

{
  long lVar1;
  uint uVar2;
  
  uVar2 = *(uint *)(param_2 + 4);
  if ((uVar2 & 0x804000) == 0) {
    if ((*(long *)(param_2 + 0x10) == 0) || (*param_2 == -0x4f)) {
      lVar1 = *(long *)(param_2 + 0x18);
    }
    else {
      sqlite3ExprDeleteNN();
      lVar1 = *(long *)(param_2 + 0x18);
    }
    if (lVar1 == 0) {
      uVar2 = *(uint *)(param_2 + 4);
      lVar1 = *(long *)(param_2 + 0x20);
      if ((uVar2 & 0x800) == 0) {
        if (lVar1 != 0) {
          exprListDeleteNN();
          uVar2 = *(uint *)(param_2 + 4);
        }
        if ((uVar2 & 0x1000000) != 0) {
          sqlite3WindowDelete(param_1,*(undefined8 *)(param_2 + 0x40));
          uVar2 = *(uint *)(param_2 + 4);
        }
      }
      else if (lVar1 != 0) {
        clearSelect(param_1,lVar1,1);
        uVar2 = *(uint *)(param_2 + 4);
      }
    }
    else {
      sqlite3ExprDeleteNN();
      uVar2 = *(uint *)(param_2 + 4);
    }
  }
  if (((uVar2 & 0x10000) != 0) && (*(long *)(param_2 + 8) != 0)) {
    sqlite3DbFreeNN();
    uVar2 = *(uint *)(param_2 + 4);
  }
  if ((uVar2 & 0x8000000) == 0) {
    sqlite3DbFreeNN(param_1,param_2);
    return;
  }
  return;
}

