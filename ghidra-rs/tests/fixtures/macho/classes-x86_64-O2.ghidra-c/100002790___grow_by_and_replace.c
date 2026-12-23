
/* std::string::__grow_by_and_replace(unsigned long, unsigned long, unsigned long, unsigned long,
   unsigned long, unsigned long, char const*) */

void __thiscall
std::string::__grow_by_and_replace
          (string *this,ulong param_1,ulong param_2,ulong param_3,ulong param_4,ulong param_5,
          ulong param_6,char *param_7)

{
  ulong uVar1;
  string *psVar2;
  ulong uVar3;
  void *pvVar4;
  ulong uVar5;
  size_t sVar6;
  ulong uVar7;
  string *psVar8;
  long lVar9;
  
  uVar7 = param_1 + param_2;
  if (0xfffffffffffffff6 < uVar7) {
    __throw_length_error_abi_nie220108_();
                    /* WARNING: Subroutine does not return */
    std::__throw_length_error_abi_nie220108_("basic_string");
  }
  uVar1 = *(ulong *)this;
  uVar5 = 0x16;
  if (((byte)*this & 1) != 0) {
    uVar5 = (uVar1 & 0xfffffffffffffffe) - 1;
  }
  uVar3 = uVar5 * 2;
  if (uVar5 * 2 < uVar7) {
    uVar3 = uVar7;
  }
  uVar7 = 0xfffffffffffffff8;
  if (uVar5 < 0x7ffffffffffffff4) {
    uVar7 = (uVar3 & 0xfffffffffffffff8) + 8;
  }
  uVar5 = 0x1a;
  if (uVar7 != 0x18) {
    uVar5 = uVar7;
  }
  pvVar4 = operator_new(uVar5);
  psVar2 = *(string **)(this + 0x10);
  psVar8 = this + 1;
  if ((uVar1 & 1) != 0) {
    psVar8 = psVar2;
  }
  if (param_4 != 0) {
    _memmove(pvVar4,psVar8,param_4);
  }
  if (param_6 != 0) {
    _memcpy((void *)((long)pvVar4 + param_4),param_7,param_6);
  }
  sVar6 = param_3 - (param_5 + param_4);
  if (sVar6 != 0) {
    _memmove((void *)((long)pvVar4 + param_6 + param_4),psVar8 + param_5 + param_4,sVar6);
  }
  lVar9 = param_6 + param_4 + sVar6;
  *(undefined1 *)((long)pvVar4 + lVar9) = 0;
  if ((uVar1 & 1) != 0) {
    operator_delete(psVar2,uVar1 & 0xfffffffffffffffe);
  }
  *(ulong *)this = uVar5 | 1;
  *(long *)(this + 8) = lVar9;
  *(void **)(this + 0x10) = pvVar4;
  return;
}

