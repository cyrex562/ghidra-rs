
undefined8 * sqlite3ExprAddCollateString(undefined8 *param_1,undefined8 *param_2,c_char *param_3)

{
  ____u8 dest;
  ulong len;
  usize uVar1;
  undefined8 *puVar2;
  
  if (param_3 != (c_char *)0x0) {
    uVar1 = strlen(param_3);
    len = uVar1 & 0x3fffffff;
    if ((len != 0) &&
       (puVar2 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,len + 0x49),
       puVar2 != (undefined8 *)0x0)) {
      dest = (____u8)(puVar2 + 9);
      puVar2[8] = 0;
      puVar2[1] = 0;
      *puVar2 = 0;
      puVar2[3] = 0;
      puVar2[2] = 0;
      *(undefined1 *)puVar2 = 0x70;
      puVar2[5] = 0;
      puVar2[4] = 0;
      puVar2[7] = 0;
      puVar2[6] = 0;
      *(undefined2 *)((long)puVar2 + 0x32) = 0xffff;
      puVar2[1] = dest;
      memcpyFast(dest,param_3,len);
      puVar2[2] = param_2;
      *(undefined4 *)(puVar2 + 5) = 1;
      dest[len] = 0;
      *(undefined4 *)((long)puVar2 + 4) = 0x1100;
      param_2 = puVar2;
    }
  }
  return param_2;
}

