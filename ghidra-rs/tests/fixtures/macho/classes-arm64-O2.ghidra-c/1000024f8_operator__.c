
/* std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#2}::TEMPNAMEPLACEHOLDERVALUE() const */

void __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
          (_lambda___2_ *this)

{
  ulong uVar1;
  undefined4 *puVar2;
  ulong uVar3;
  void *pvVar4;
  void *pvVar5;
  size_t sVar6;
  ulong uVar7;
  undefined8 *puVar8;
  undefined4 *puVar9;
  
  puVar8 = *(undefined8 **)(this + 0x10);
  pvVar4 = (void *)*puVar8;
  sVar6 = puVar8[1] - (long)pvVar4;
  uVar1 = ((long)sVar6 >> 2) + 1;
  if (uVar1 >> 0x3e == 0) {
    uVar7 = puVar8[2] - (long)pvVar4;
    uVar3 = (long)uVar7 >> 1;
    if ((ulong)((long)uVar7 >> 1) <= uVar1) {
      uVar3 = uVar1;
    }
    if (0x7ffffffffffffffb < uVar7) {
      uVar3 = 0x3fffffffffffffff;
    }
    if (uVar3 >> 0x3e == 0) {
      puVar9 = *(undefined4 **)(this + 8);
      pvVar5 = operator_new(uVar3 * 4);
      puVar2 = (undefined4 *)((long)pvVar5 + sVar6);
      *puVar2 = *puVar9;
      _memcpy(puVar2 + -((long)sVar6 >> 2),pvVar4,sVar6);
      *puVar8 = puVar2 + -((long)sVar6 >> 2);
      puVar8[1] = puVar2 + 1;
      puVar8[2] = (void *)((long)pvVar5 + uVar3 * 4);
      if (pvVar4 != (void *)0x0) {
        operator_delete(pvVar4,uVar7);
      }
      **(undefined8 **)this = puVar2 + 1;
      return;
    }
  }
  else {
    __throw_length_error_abi_nie220108_();
  }
                    /* WARNING: Subroutine does not return */
  __throw_bad_array_new_length_abi_nie220108_();
}

