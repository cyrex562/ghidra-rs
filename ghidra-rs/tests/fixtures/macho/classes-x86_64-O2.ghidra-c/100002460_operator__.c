
/* std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#2}::TEMPNAMEPLACEHOLDERVALUE() const */

void __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
          (_lambda___2_ *this)

{
  ulong uVar1;
  long lVar2;
  undefined8 *puVar3;
  void *pvVar4;
  undefined4 *puVar5;
  void *pvVar6;
  ulong uVar7;
  ulong uVar8;
  void *pvVar9;
  size_t sVar10;
  
  puVar3 = *(undefined8 **)(this + 0x10);
  pvVar4 = (void *)*puVar3;
  sVar10 = puVar3[1] - (long)pvVar4;
  uVar1 = ((long)sVar10 >> 2) + 1;
  if (uVar1 >> 0x3e == 0) {
    uVar7 = puVar3[2] - (long)pvVar4;
    uVar8 = (long)uVar7 >> 1;
    if ((ulong)((long)uVar7 >> 1) <= uVar1) {
      uVar8 = uVar1;
    }
    if (0x7ffffffffffffffb < uVar7) {
      uVar8 = 0x3fffffffffffffff;
    }
    if (uVar8 < 0x4000000000000000) {
      puVar5 = *(undefined4 **)(this + 8);
      pvVar6 = operator_new(uVar8 * 4);
      *(undefined4 *)((long)pvVar6 + sVar10) = *puVar5;
      lVar2 = (long)pvVar6 + sVar10 + 4;
      pvVar9 = (void *)((long)pvVar6 + ((long)sVar10 >> 2) * -4 + sVar10);
      _memcpy(pvVar9,pvVar4,sVar10);
      *puVar3 = pvVar9;
      puVar3[1] = lVar2;
      puVar3[2] = (void *)((long)pvVar6 + uVar8 * 4);
      if (pvVar4 != (void *)0x0) {
        operator_delete(pvVar4,uVar7);
      }
      **(long **)this = lVar2;
      return;
    }
  }
  else {
    __throw_length_error_abi_nie220108_();
  }
                    /* WARNING: Subroutine does not return */
  __throw_bad_array_new_length_abi_nie220108_();
}

