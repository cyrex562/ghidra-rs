
/* std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#2}::TEMPNAMEPLACEHOLDERVALUE() const */

void __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
          (_lambda___2_ *this)

{
  void *pvVar1;
  uint uVar2;
  undefined4 *puVar3;
  undefined4 *puVar4;
  usize len;
  undefined4 *puVar5;
  uint uVar6;
  ____const_u8 src;
  
  puVar4 = *(undefined4 **)(this + 8);
  src = (____const_u8)*puVar4;
  len = puVar4[1] - (int)src;
  uVar6 = ((int)len >> 2) + 1;
  if (uVar6 < 0x40000000) {
    uVar2 = puVar4[2] - (int)src;
    if (uVar6 < (uint)((int)uVar2 >> 1)) {
      uVar6 = (int)uVar2 >> 1;
    }
    if (0x7ffffffb < uVar2) {
      uVar6 = 0x3fffffff;
    }
    if (uVar6 < 0x40000000) {
      puVar3 = *(undefined4 **)(this + 4);
      pvVar1 = operator_new(uVar6 << 2);
      puVar5 = (undefined4 *)((int)pvVar1 + len);
      *puVar5 = *puVar3;
      memcpyFast((____u8)(puVar5 + -((int)len >> 2)),src,len);
      *puVar4 = puVar5 + -((int)len >> 2);
      puVar4[1] = puVar5 + 1;
      puVar4[2] = (void *)((int)pvVar1 + uVar6 * 4);
      if (src != (____const_u8)0x0) {
        operator_delete(src,uVar2);
      }
      **(undefined4 **)this = puVar5 + 1;
      return;
    }
  }
  else {
    __throw_length_error_abi_nie220108_();
  }
                    /* WARNING: Subroutine does not return */
  __throw_bad_array_new_length_abi_nie220108_();
}

