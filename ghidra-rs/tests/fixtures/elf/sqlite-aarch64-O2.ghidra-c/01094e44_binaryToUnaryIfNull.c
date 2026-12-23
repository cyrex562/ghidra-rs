
void binaryToUnaryIfNull(undefined8 *param_1,char *param_2,undefined1 *param_3,undefined1 param_4)

{
  undefined8 uVar1;
  
  if ((((param_2 != (char *)0x0) && (param_3 != (undefined1 *)0x0)) && (*param_2 == 'x')) &&
     (*(byte *)((long)param_1 + 0x10c) < 2)) {
    uVar1 = *param_1;
    *param_3 = param_4;
    if (*(long *)(param_3 + 0x18) != 0) {
      sqlite3ExprDeleteNN(uVar1);
    }
    *(undefined8 *)(param_3 + 0x18) = 0;
  }
  return;
}

