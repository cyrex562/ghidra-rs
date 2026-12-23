
/* std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#2}::TEMPNAMEPLACEHOLDERVALUE() const */

void __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
          (_lambda___2_ *this)

{
  int iVar1;
  undefined4 *puVar2;
  void *__src;
  undefined4 *puVar3;
  uint uVar4;
  void *pvVar5;
  uint uVar6;
  uint uVar7;
  size_t __n;
  void *__dest;
  
  puVar2 = *(undefined4 **)(this + 8);
  __src = (void *)*puVar2;
  __n = puVar2[1] - (int)__src;
  uVar4 = ((int)__n >> 2) + 1;
  if (uVar4 < 0x40000000) {
    uVar7 = puVar2[2] - (int)__src;
    uVar6 = (int)uVar7 >> 1;
    if ((uint)((int)uVar7 >> 1) <= uVar4) {
      uVar6 = uVar4;
    }
    uVar4 = 0x3fffffff;
    if (uVar7 < 0x7ffffffc) {
      uVar4 = uVar6;
    }
    if (uVar4 < 0x40000000) {
      puVar3 = *(undefined4 **)(this + 4);
      pvVar5 = operator_new(uVar4 * 4);
      *(undefined4 *)((int)pvVar5 + __n) = *puVar3;
      __dest = (void *)((int)pvVar5 + ((int)__n >> 2) * -4 + __n);
      iVar1 = (int)pvVar5 + __n + 4;
      memcpy(__dest,__src,__n);
      *puVar2 = __dest;
      puVar2[1] = iVar1;
      puVar2[2] = (void *)((int)pvVar5 + uVar4 * 4);
      if (__src != (void *)0x0) {
        operator_delete(__src,uVar7);
      }
      **(int **)this = iVar1;
      return;
    }
  }
  else {
    __throw_length_error_abi_nie220108_();
  }
                    /* WARNING: Subroutine does not return */
  __throw_bad_array_new_length_abi_nie220108_();
}

