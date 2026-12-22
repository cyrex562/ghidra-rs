
void sqlite3VdbeFrameMemDel(long *param_1)

{
  param_1[1] = *(long *)(*param_1 + 0x110);
  *(long **)(*param_1 + 0x110) = param_1;
  return;
}

