
void lerp(void)

{
  undefined1 in_vs0 [16];
  undefined1 in_vs1 [16];
  undefined1 in_vs2 [16];
  undefined1 in_vs3 [16];
  
  xssubdpOp(in_vs2,in_vs1,in_vs0);
  xsmaddadpOp(in_vs0,in_vs3,in_vs1);
  return;
}

