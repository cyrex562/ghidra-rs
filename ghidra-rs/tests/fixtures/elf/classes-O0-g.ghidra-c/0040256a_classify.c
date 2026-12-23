
/* WARNING: Struct "Square": ignoring overlapping field "side_" */

int classify(Shape *s)

{
  int iVar1;
  long lVar2;
  Shape *s_local;
  Square *sq;
  
  if (s == (Shape *)0x0) {
    sq = (Square *)0x0;
  }
  else {
    sq = (Square *)__dynamic_cast(s,&geo::Shape::typeinfo,&geo::Square::typeinfo,0);
  }
  if (sq == (Square *)0x0) {
    if (s == (Shape *)0x0) {
      lVar2 = 0;
    }
    else {
      lVar2 = __dynamic_cast(s,&geo::Shape::typeinfo,&geo::Rect::typeinfo,0);
    }
    if (lVar2 == 0) {
      if (s == (Shape *)0x0) {
        lVar2 = 0;
      }
      else {
        lVar2 = __dynamic_cast(s,&geo::Shape::typeinfo,&geo::Circle::typeinfo,0);
      }
      if (lVar2 == 0) {
        iVar1 = 0;
      }
      else {
        iVar1 = 300;
      }
    }
    else {
      iVar1 = 200;
    }
  }
  else {
    iVar1 = geo::Square::side(sq);
    iVar1 = iVar1 + 100;
  }
  return iVar1;
}

