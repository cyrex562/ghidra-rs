
int main(int argc,char **argv)

{
  long lVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  size_type sVar13;
  char *param1;
  long in_FS_OFFSET;
  char **argv_local;
  int argc_local;
  int x;
  int y;
  int total;
  Pair p;
  string d;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  y = argc + 10;
  x = argc;
  swap_ref(&x,&y);
  Pair::Pair(&p,argc,argc + 1);
                    /* try { // try from 00403084 to 00403088 has its CatchHandler @ 004031b5 */
  describe(&d,argc);
                    /* try { // try from 00403091 to 0040316c has its CatchHandler @ 004031a0 */
  iVar2 = shape_total(argc);
  iVar3 = stack_total(argc);
  iVar4 = operator_total(argc);
  iVar5 = template_total(argc);
  iVar6 = namespace_total(argc);
  iVar7 = exception_total(argc);
  iVar8 = heap_sum(argc + 3);
  iVar9 = widget_total(argc);
  iVar10 = vector_total(argc);
  iVar11 = Pair::total(&p);
  iVar2 = (iVar2 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 + iVar10 + iVar11 + x) - y;
  sVar13 = std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::size(&d)
  ;
  total = (int)sVar13 + iVar2;
  iVar2 = geo::Shape::live();
  param1 = std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::c_str
                     (&d);
  printf("%s total=%d live=%d\n",param1,total,iVar2);
  uVar12 = total & 0x7f;
  std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::~basic_string(&d)
  ;
  Pair::~Pair(&p);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar12;
}

