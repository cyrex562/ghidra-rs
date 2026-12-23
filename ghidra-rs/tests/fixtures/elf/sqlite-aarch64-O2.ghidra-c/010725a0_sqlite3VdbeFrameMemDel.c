
void sqlite3VdbeFrameMemDel(long *param_1)

{
  long lVar1;
  
  lVar1 = *(long *)(*param_1 + 0x110);
  *(long **)(*param_1 + 0x110) = param_1;
  param_1[1] = lVar1;
  return;
}

