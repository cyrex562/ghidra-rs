
/* classify(geo::Shape const*) */

int classify(Shape *param_1)

{
  int iVar1;
  long lVar2;
  Square *local_10;
  
  if (param_1 == (Shape *)0x0) {
    local_10 = (Square *)0x0;
  }
  else {
    local_10 = (Square *)__dynamic_cast(param_1,&geo::Shape::typeinfo,&geo::Square::typeinfo,0);
  }
  if (local_10 == (Square *)0x0) {
    if (param_1 == (Shape *)0x0) {
      lVar2 = 0;
    }
    else {
      lVar2 = __dynamic_cast(param_1,&geo::Shape::typeinfo,&geo::Rect::typeinfo,0);
    }
    if (lVar2 == 0) {
      if (param_1 == (Shape *)0x0) {
        lVar2 = 0;
      }
      else {
        lVar2 = __dynamic_cast(param_1,&geo::Shape::typeinfo,&geo::Circle::typeinfo,0);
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
    iVar1 = geo::Square::side(local_10);
    iVar1 = iVar1 + 100;
  }
  return iVar1;
}

