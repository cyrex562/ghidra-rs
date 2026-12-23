
/* std::string::append(char const*, unsigned long) */

string * __thiscall std::string::append(string *this,char *param_1,ulong param_2)

{
  ulong uVar1;
  ulong uVar2;
  string *psVar3;
  ulong uVar4;
  long lVar5;
  
  uVar1 = *(ulong *)this;
  uVar2 = 0x16;
  if (((byte)*this & 1) != 0) {
    uVar2 = (uVar1 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar1 & 1) == 0) {
    uVar4 = (ulong)((uint)(uVar1 >> 1) & 0x7f);
  }
  else {
    uVar4 = *(ulong *)(this + 8);
  }
  if (uVar2 - uVar4 < param_2) {
    __grow_by_and_replace(this,uVar2,(param_2 - uVar2) + uVar4,uVar4,uVar4,0,param_2,param_1);
  }
  else if (param_2 != 0) {
    if ((uVar1 & 1) == 0) {
      psVar3 = this + 1;
    }
    else {
      psVar3 = *(string **)(this + 0x10);
    }
    _memmove(psVar3 + uVar4,param_1,param_2);
    lVar5 = uVar4 + param_2;
    if (((byte)*this & 1) == 0) {
      *this = (string)((char)lVar5 * '\x02');
    }
    else {
      *(long *)(this + 8) = lVar5;
    }
    psVar3[lVar5] = (string)0x0;
  }
  return this;
}

