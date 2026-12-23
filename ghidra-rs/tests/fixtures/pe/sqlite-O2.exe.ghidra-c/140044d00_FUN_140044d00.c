
void FUN_140044d00(longlong *param_1)

{
  param_1[1] = *(longlong *)(*param_1 + 0x110);
  *(longlong **)(*param_1 + 0x110) = param_1;
  return;
}

