
c_int __ispunct_l(c_int c)

{
  uint uVar1;
  
  uVar1 = 0;
  if ((c - 0x21U & 0xff) < 0x5e) {
    uVar1 = (uint)(((c & 0x5fU) - 0x5b & 0xff) < 0xe6 && (c - 0x3aU & 0xff) < 0xf6);
  }
  return uVar1;
}

