
long sqlite3SrcListAppendList(undefined8 *param_1,long param_2,int *param_3)

{
  long lVar1;
  
  if (param_3 != (int *)0x0) {
    lVar1 = sqlite3SrcListEnlarge(param_1,param_2,*param_3,1);
    if (lVar1 != 0) {
      memcpy((void *)(lVar1 + 0x78),param_3 + 2,(long)*param_3 * 0x70);
      sqlite3DbFreeNN(*param_1,param_3);
      return lVar1;
    }
    sqlite3SrcListDelete(*param_1,param_3);
  }
  return param_2;
}

