/// <reference types="vite/client" />

declare module '*?raw' {
  const content: string
  export default content
}

declare module '*.yml?raw' {
  const content: string
  export default content
}
