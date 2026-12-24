import {
  createBrowserRouter,
  createHashRouter,
  RouteObject,
} from 'react-router'

import Layout from './_layout'
import { navItems } from './_navigation'

const createAppRouter =
  typeof IS_DSM_WEB !== 'undefined' && IS_DSM_WEB
    ? createHashRouter
    : createBrowserRouter

export const router = createAppRouter([
  {
    path: '/',
    Component: Layout,
    children: navItems.map(
      (item) =>
        ({
          path: item.path,
          Component: item.Component,
        }) as RouteObject,
    ),
  },
])
