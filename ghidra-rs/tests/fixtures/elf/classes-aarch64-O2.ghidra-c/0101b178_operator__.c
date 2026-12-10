
/* std::vector<int, std::allocator<int>
   >::emplace_back<int>(int&&)::{lambda()#2}::TEMPNAMEPLACEHOLDERVALUE() const */

void __thiscall
std::vector<int,std::allocator<int>>::emplace_back<int>(int&&)::{lambda()#2}::operator()
          (_lambda___2_ *this)

{
  ulong uVar1;
  undefined4 *puVar2;
  void *__src;
  void *pvVar3;
  ulong uVar4;
  size_t __n;
  undefined8 *puVar5;
  undefined4 *puVar6;
  
  puVar5 = *(undefined8 **)(this + 0x10);
  __src = (void *)*puVar5;
  __n = puVar5[1] - (long)__src;
  uVar1 = ((long)__n >> 2) + 1;
  if (uVar1 >> 0x3e == 0) {
    uVar4 = puVar5[2] - (long)__src >> 1;
    if (uVar4 <= uVar1) {
      uVar4 = uVar1;
    }
    if (0x7ffffffffffffffb < (ulong)(puVar5[2] - (long)__src)) {
      uVar4 = 0x3fffffffffffffff;
    }
    if (uVar4 >> 0x3e == 0) {
      puVar6 = *(undefined4 **)(this + 8);
      pvVar3 = operator_new(uVar4 * 4);
      puVar2 = (undefined4 *)((long)pvVar3 + __n);
      *puVar2 = *puVar6;
      memcpy(puVar2 + -((long)__n >> 2),__src,__n);
      *puVar5 = puVar2 + -((long)__n >> 2);
      puVar5[1] = puVar2 + 1;
      puVar5[2] = (void *)((long)pvVar3 + uVar4 * 4);
      if (__src != (void *)0x0) {
        free(__src);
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

