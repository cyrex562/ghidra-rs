
double poly(double param_1)

{
  undefined1 in_v1 [16];
  undefined1 in_v2 [16];
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  
  vldi(in_v1,0xfffffffffffffc00);
  auVar1 = vldi(in_v2,0xfffffffffffffc08);
  auVar2 = vldi(auVar1,0xfffffffffffffcf0);
  vldi(auVar2,0xfffffffffffffc10);
  return ((param_1 * auVar1._0_8_ + 4.94065645841247e-324) * param_1 + 9.88131291682493e-324) *
         param_1 + 9.88131291682493e-324;
}

