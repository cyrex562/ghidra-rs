
/* std::string::append(char const*, unsigned long) */

string * __thiscall std::string::append(string *this,char *param_1,ulong param_2)

{
  ulong uVar1;
  long lVar2;
  size_t sVar3;
  ulong uVar4;
  ulong uVar5;
  string *psVar6;
  ulong uVar7;
  string sVar8;
  void *pvVar9;
  ulong uVar10;
  string *psVar11;
  
  sVar8 = this[0x17];
  uVar7 = *(ulong *)(this + 0x10);
  uVar10 = (uVar7 & 0x7fffffffffffffff) - 1;
  if (-1 < (long)(char)sVar8) {
    uVar10 = 0x16;
  }
  sVar3 = *(size_t *)(this + 8);
  if (-1 < (char)sVar8) {
    sVar3 = (long)(char)sVar8;
  }
  if (uVar10 - sVar3 < param_2) {
    uVar1 = sVar3 + param_2;
    if (0x7ffffffffffffff6 < uVar1) {
      __throw_length_error_abi_nie220108_();
                    /* WARNING: Subroutine does not return */
      std::__throw_length_error_abi_nie220108_("basic_string");
    }
    uVar4 = uVar1;
    if (uVar1 <= uVar10 * 2) {
      uVar4 = uVar10 * 2;
    }
    uVar5 = 0x7ffffffffffffff8;
    if (uVar10 < 0x3ffffffffffffff4) {
      uVar5 = (uVar4 & 0x7ffffffffffffff8) + 8;
    }
    uVar10 = 0x19;
    if (uVar5 != 0x18) {
      uVar10 = uVar5;
    }
    pvVar9 = operator_new(uVar10);
    psVar11 = *(string **)this;
    if (sVar3 != 0) {
      psVar6 = psVar11;
      if (-1 < (char)sVar8) {
        psVar6 = this;
      }
      _memmove(pvVar9,psVar6,sVar3);
    }
    _memcpy((void *)((long)pvVar9 + sVar3),param_1,param_2);
    *(undefined1 *)((long)pvVar9 + uVar1) = 0;
    if ((char)sVar8 < '\0') {
      operator_delete(psVar11,uVar7 & 0x7fffffffffffffff);
    }
    *(void **)this = pvVar9;
    *(ulong *)(this + 8) = uVar1;
    *(ulong *)(this + 0x10) = uVar10 | 0x8000000000000000;
  }
  else if (param_2 != 0) {
    psVar11 = *(string **)this;
    if (-1 < (char)sVar8) {
      psVar11 = this;
    }
    _memmove(psVar11 + sVar3,param_1,param_2);
    lVar2 = sVar3 + param_2;
    if ((char)this[0x17] < '\0') {
      *(long *)(this + 8) = lVar2;
    }
    else {
      this[0x17] = (string)((byte)lVar2 & 0x7f);
    }
    psVar11[lVar2] = (string)0x0;
  }
  return this;
}

