
int flags_bump(flags *f)

{
  uint uVar1;
  
  uVar1 = f->count + 1;
  f->count = uVar1;
  if (4000 < (ushort)(uVar1 & 0xffff0fff)) {
    f->ready = 0;
  }
  return uVar1 & 0xfff;
}

