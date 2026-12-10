
/* WARNING: Removing unreachable block (ram,0x01020910) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* describe(int) */

void describe(int param_1)

{
  string *in_x8;
  string sStack_30;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  _ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2B9nie220108ILi0EEEPKc
            (in_x8,&DAT_0100137c);
                    /* try { // try from 010208d4 to 010208db has its CatchHandler @ 01020914 */
  std::__1::to_string(&sStack_30,param_1);
                    /* try { // try from 010208e0 to 010208eb has its CatchHandler @ 01020924 */
  std::string::operator+=[abi_nie220108_(in_x8,(string *)&sStack_30);
  std::__1::basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_>::
  ~basic_string(&sStack_30);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return;
}

