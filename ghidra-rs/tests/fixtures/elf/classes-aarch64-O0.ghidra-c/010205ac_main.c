
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint main(int param_1)

{
  uint param2;
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  char *param1;
  basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_> bStack_60;
  int local_48;
  int local_44;
  Pair aPStack_40 [40];
  long local_18;
  
  local_18 = ___stack_chk_guard;
  local_48 = param_1 + 10;
  local_44 = param_1;
  swap_ref(&local_44,&local_48);
  Pair::Pair(aPStack_40,param_1,param_1 + 1);
                    /* try { // try from 0102060c to 01020613 has its CatchHandler @ 01020808 */
  describe(param_1);
                    /* try { // try from 0102061c to 010207af has its CatchHandler @ 01020818 */
  iVar1 = shape_total(param_1);
  iVar2 = stack_total(param_1);
  iVar3 = operator_total(param_1);
  iVar4 = template_total(param_1);
  iVar5 = namespace_total(param_1);
  iVar6 = exception_total(param_1);
  iVar7 = heap_sum(param_1 + 3);
  iVar8 = widget_total(param_1);
  iVar9 = vector_total(param_1);
  iVar10 = Pair::total(aPStack_40);
  iVar1 = (iVar1 + iVar2 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 + iVar10 + local_44
          ) - local_48;
  iVar2 = std::string::size_abi_nie220108_((string *)&bStack_60);
  param2 = iVar1 + iVar2;
  param1 = (char *)std::string::c_str_abi_nie220108_((string *)&bStack_60);
  iVar1 = geo::Shape::live();
  printf("%s total=%d live=%d\n",param1,param2,iVar1);
  std::__1::basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_>::
  ~basic_string(&bStack_60);
  Pair::~Pair(aPStack_40);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return param2 & 0x7f;
}

