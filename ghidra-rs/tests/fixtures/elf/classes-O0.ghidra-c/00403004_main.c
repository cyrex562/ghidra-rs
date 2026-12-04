
uint main(int param_1)

{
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
  uint uVar11;
  char *param1;
  long in_FS_OFFSET;
  int local_84;
  int local_80;
  uint local_7c;
  Pair local_78 [48];
  string local_48 [40];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_80 = param_1 + 10;
  local_84 = param_1;
  swap_ref(&local_84,&local_80);
  Pair::Pair(local_78,param_1,param_1 + 1);
                    /* try { // try from 00403084 to 00403088 has its CatchHandler @ 004031b5 */
  describe((int)local_48);
                    /* try { // try from 00403091 to 0040316c has its CatchHandler @ 004031a0 */
  iVar1 = shape_total(param_1);
  iVar2 = stack_total(param_1);
  iVar3 = operator_total(param_1);
  iVar4 = template_total(param_1);
  iVar5 = namespace_total(param_1);
  iVar6 = exception_total(param_1);
  iVar7 = heap_sum(param_1 + 3);
  iVar8 = widget_total(param_1);
  iVar9 = vector_total(param_1);
  iVar10 = Pair::total(local_78);
  iVar2 = (iVar1 + iVar2 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 + iVar10 + local_84
          ) - local_80;
  iVar1 = std::__cxx11::string::size(local_48);
  local_7c = iVar1 + iVar2;
  iVar1 = geo::Shape::live();
  param1 = (char *)std::__cxx11::string::c_str(local_48);
  printf("%s total=%d live=%d\n",param1,local_7c,iVar1);
  uVar11 = local_7c & 0x7f;
  std::__cxx11::string::~string(local_48);
  Pair::~Pair(local_78);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar11;
}

