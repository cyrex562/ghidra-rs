
undefined8 * sqlite3ExprListAppendNew(undefined8 param_1,long param_2)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)sqlite3DbMallocRawNN(param_1,0x80);
  if (puVar1 == (undefined8 *)0x0) {
    if (param_2 != 0) {
      sqlite3ExprDeleteNN(param_1,param_2);
    }
  }
  else {
    puVar1[3] = 0;
    *(undefined1 (*) [16])(puVar1 + 1) = (undefined1  [16])0x0;
    *puVar1 = 0x400000001;
    puVar1[1] = param_2;
  }
  return puVar1;
}

