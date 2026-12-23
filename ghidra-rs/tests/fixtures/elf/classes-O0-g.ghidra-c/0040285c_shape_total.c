
/* WARNING: Removing unreachable block (ram,0x004028ec) */
/* WARNING: Removing unreachable block (ram,0x004028af) */
/* WARNING: Removing unreachable block (ram,0x00402926) */
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */

int shape_total(int argc)

{
  long lVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  Rect *this;
  Shape *pSVar5;
  size_t sVar6;
  long in_FS_OFFSET;
  int argc_local;
  int total;
  int i;
  int i_1;
  Shape *shapes [3];
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  this = operator_new(0x18);
  geo::Rect::Rect(this,10,argc + 2,3);
  shapes[0] = &this->super_Shape;
  pSVar5 = operator_new(0x18);
  geo::Square::Square((Square *)pSVar5,0xb,argc + 1);
  shapes[1] = pSVar5;
  pSVar5 = operator_new(0x10);
  geo::Circle::Circle((Circle *)pSVar5,0xc,argc);
  shapes[2] = pSVar5;
  total = 0;
  for (i = 0; i < 3; i = i + 1) {
    iVar2 = (*shapes[i]->_vptr_Shape[2])(shapes[i]);
    iVar3 = (*shapes[i]->_vptr_Shape[3])(shapes[i]);
    iVar4 = classify(shapes[i]);
    total = total + iVar4 + iVar2 + iVar3;
  }
  sVar6 = type_name_len(shapes[1]);
  geo::Rect::grow((Rect *)shapes[0],argc);
  iVar2 = (*shapes[0]->_vptr_Shape[2])(shapes[0]);
  iVar3 = geo::Shape::live();
  for (i_1 = 0; i_1 < 3; i_1 = i_1 + 1) {
    pSVar5 = shapes[i_1];
    if (pSVar5 != (Shape *)0x0) {
      (*pSVar5->_vptr_Shape[1])(pSVar5);
    }
  }
  iVar4 = geo::Shape::live();
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4 + total + (int)sVar6 + iVar3 + iVar2;
}

